//! Evidence 0.2 five-profile verifier, exact `schema_version` dispatcher, and lossless legacy 0.1 adapter.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::mcj1::{self, JsonValue, Mcj1Error};

use crate::base64::{decode_standard, encode_standard};
use crate::{EVIDENCE_SCHEMA_VERSION, LEGACY_SCHEMA_VERSION};

/// Known legacy 0.1 top-level keys required to select the read-only legacy branch.
const LEGACY_REQUIRED_KEYS: [&str; 8] = [
    "tenant_id",
    "asset",
    "policy_revision_digest",
    "check",
    "mappings",
    "observation",
    "result",
    "signature",
];

/// Reserved member names forbidden inside `legacy_source` (EC-05).
const RESERVED_LEGACY_SOURCE_MEMBERS: [&str; 5] = [
    "authority",
    "original_authority",
    "observation",
    "original_observation",
    "collection_metadata",
];

/// Evidence 0.2 five-profile discriminator union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceProfile {
    /// Compliance check assessment (`compliance-assessment`, OCSF 2003).
    ComplianceAssessment,
    /// Asset/device inventory observation (`inventory-observation`, OCSF 5001).
    InventoryObservation,
    /// Vulnerability finding (`vulnerability-finding`, OCSF 2002).
    VulnerabilityFinding,
    /// Plan step execution receipt (`execution-receipt`, native-only).
    ExecutionReceipt,
    /// Cryptographic attestation appraisal (`attestation-appraisal`, native-only).
    AttestationAppraisal,
}

impl EvidenceProfile {
    /// Canonical wire discriminator string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ComplianceAssessment => "compliance-assessment",
            Self::InventoryObservation => "inventory-observation",
            Self::VulnerabilityFinding => "vulnerability-finding",
            Self::ExecutionReceipt => "execution-receipt",
            Self::AttestationAppraisal => "attestation-appraisal",
        }
    }

    /// Parse a wire profile discriminator.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "compliance-assessment" => Some(Self::ComplianceAssessment),
            "inventory-observation" => Some(Self::InventoryObservation),
            "vulnerability-finding" => Some(Self::VulnerabilityFinding),
            "execution-receipt" => Some(Self::ExecutionReceipt),
            "attestation-appraisal" => Some(Self::AttestationAppraisal),
            _ => None,
        }
    }

    /// Pinned OCSF 1.10.0 class UID, or `None` for native-only profiles.
    #[must_use]
    pub const fn ocsf_class_uid(self) -> Option<u16> {
        match self {
            Self::ComplianceAssessment => Some(2003),
            Self::InventoryObservation => Some(5001),
            Self::VulnerabilityFinding => Some(2002),
            Self::ExecutionReceipt | Self::AttestationAppraisal => None,
        }
    }
}

/// Evidence authority origin (`native` or `imported`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityOrigin {
    /// Produced directly under the recording authority.
    Native,
    /// Adopted from another authority or an earlier contract version.
    Imported,
}

impl AuthorityOrigin {
    /// Wire label for the origin.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Imported => "imported",
        }
    }
}

/// Authority source (`server` or `self`; `remote` is never an authority source).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthoritySource {
    /// Server authority.
    Server,
    /// Local self-mode authority.
    SelfMode,
}

impl AuthoritySource {
    /// Wire label for the authority source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::SelfMode => "self",
        }
    }
}

/// Version branch selected by the exact `schema_version` dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DispatchBranch {
    /// Explicit `schema_version == "0.2"`.
    Current02,
    /// Unversioned complete legacy 0.1 compliance record.
    Legacy01,
}

impl DispatchBranch {
    /// Wire branch label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current02 => EVIDENCE_SCHEMA_VERSION,
            Self::Legacy01 => LEGACY_SCHEMA_VERSION,
        }
    }
}

/// Original signature verification outcome recorded in `import_provenance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginalSignatureCheck {
    /// Original signature verified against a trusted key.
    Verified,
    /// Historical signature could not be cryptographically verified; cannot be promoted.
    Unverifiable,
    /// Original signature verification failed (rejected by EC-08).
    Failed,
}

impl OriginalSignatureCheck {
    /// Wire label for the signature check status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverifiable => "unverifiable",
            Self::Failed => "failed",
        }
    }
}

/// Metadata supplied by an importing authority when adapting a legacy 0.1 record to 0.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImportContext {
    /// Importing authority source (`server` or `self`).
    pub authority_source: AuthoritySource,
    /// Execution path of the importer (e.g. `server-connector` or `self-local`).
    pub executed_via: String,
    /// Non-empty identifier of the authenticated import receipt.
    pub import_ref: String,
    /// Timestamp when the import occurred (RFC 3339).
    pub imported_at: String,
    /// Identifier of the importing component.
    pub importer: String,
    /// Result of checking the original 0.1 signature (`Failed` is rejected).
    pub original_signature_check: OriginalSignatureCheck,
    /// Signer identifier for the importing authority's 0.2 signature.
    pub import_signer: String,
    /// Signature algorithm for the importing authority's 0.2 signature.
    pub import_algorithm: String,
    /// Signature digest for the importing authority's 0.2 signature.
    pub import_digest: String,
}

/// Verified evidence record returned by [`verify_evidence_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEvidence {
    /// Selected dispatch branch (`0.2` or read-only `0.1`).
    pub branch: DispatchBranch,
    /// Contract schema version (`"0.2"` or `"0.1"`).
    pub schema_version: &'static str,
    /// Validated evidence profile.
    pub profile: EvidenceProfile,
    /// Record identifier (`legacy-sha256:<hex>` for unadapted 0.1 records).
    pub record_id: String,
    /// Tenant scope identifier.
    pub tenant_id: String,
    /// Authority origin (`Native` or `Imported`).
    pub origin: AuthorityOrigin,
    /// Parsed JSON record preserving all unknown optional fields at every depth.
    pub record: JsonValue,
    /// Top-level field names outside the 0.1 contract (populated for 0.1 records).
    pub unmapped_legacy_fields: Vec<String>,
    /// Pinned OCSF 1.10.0 class UID when a ratified mapping exists.
    pub ocsf_class_uid: Option<u16>,
}

/// Typed error returned by evidence dispatch, verification, and adaptation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// Input is not valid canonical-compatible JSON.
    InvalidJson(Mcj1Error),
    /// Root JSON value is not an object.
    NotAnObject,
    /// Explicit unsupported `schema_version` or unversioned non-0.1 shape (zero fallback).
    UnsupportedVersion {
        /// Observed `schema_version` string when present, or `None`.
        found: Option<String>,
    },
    /// Required field missing or has an invalid type/value.
    SchemaViolation {
        /// Dot-separated field path.
        field: &'static str,
        /// Human-readable reason.
        detail: &'static str,
    },
    /// Unknown critical extension encountered (EC-01 / EC-05).
    UnknownCriticalExtension {
        /// Unknown extension name.
        extension: String,
    },
    /// Imported record is missing a non-empty `authority.import_ref` (EC-02).
    ImportRefRequired,
    /// Imported record is missing `import_provenance` (EC-02).
    ImportProvenanceRequired,
    /// Record carrying `legacy_source` must declare `authority.origin = "imported"` (EC-03).
    LegacySourceRequiresImportedOrigin,
    /// `legacy_source.original_sha256` does not match SHA-256 of decoded `original_bytes_b64` (EC-04).
    LegacyDigestMismatch {
        /// Declared digest in `legacy_source.original_sha256`.
        expected: String,
        /// Computed SHA-256 of decoded `original_bytes_b64`.
        actual: String,
    },
    /// Decoded `legacy_source.original_bytes_b64` is not a valid 0.1 record (EC-04).
    LegacyOriginalInvalid {
        /// Reason the original bytes failed decoding or 0.1 validation.
        detail: &'static str,
    },
    /// Mapped field in a 0.2 adapted record disagrees with the original 0.1 bytes (EC-05).
    LegacyFieldMismatch {
        /// Field name that diverged from the original 0.1 record.
        field: &'static str,
    },
    /// Reserved member inside `legacy_source` fabricating authority or observation (EC-05).
    ReservedLegacySourceMember {
        /// Forbidden member name.
        member: String,
    },
    /// Legacy 0.1 record carries a forbidden `authority` field (EC-05).
    LegacyAuthorityForbidden,
    /// Legacy alias was promoted into `subject.aliases` with fabricated authority (EC-05).
    LegacyAliasPromoted,
    /// `result.status_id` disagrees with `result.status` under `result_status_id_map` (EC-06).
    StatusIdMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `result.status_id`.
        status_id: i64,
    },
    /// Execution receipt `result.status` disagrees with `outcome` (EC-06).
    ExecutionOutcomeMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `outcome`.
        outcome: String,
    },
    /// Imported evidence or `legacy_source` presented as execution authority (EC-07).
    ImportedExecutionAuthorityForbidden,
    /// Imported record has `original_signature_check = "failed"` (EC-08).
    OriginalSignatureFailed,
}

impl EvidenceError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidJson(_) => "invalid_json",
            Self::NotAnObject => "not_an_object",
            Self::UnsupportedVersion { .. } => "unsupported_version",
            Self::SchemaViolation { .. } => "schema_violation",
            Self::UnknownCriticalExtension { .. } => "unknown_critical_extension",
            Self::ImportRefRequired => "import_ref_required",
            Self::ImportProvenanceRequired => "import_provenance_required",
            Self::LegacySourceRequiresImportedOrigin => "legacy_source_requires_imported_origin",
            Self::LegacyDigestMismatch { .. } => "legacy_digest_mismatch",
            Self::LegacyOriginalInvalid { .. } => "legacy_original_invalid",
            Self::LegacyFieldMismatch { .. } => "legacy_field_mismatch",
            Self::ReservedLegacySourceMember { .. } => "reserved_legacy_source_member",
            Self::LegacyAuthorityForbidden => "legacy_authority_forbidden",
            Self::LegacyAliasPromoted => "legacy_alias_promoted",
            Self::StatusIdMismatch { .. } => "status_id_mismatch",
            Self::ExecutionOutcomeMismatch { .. } => "execution_outcome_mismatch",
            Self::ImportedExecutionAuthorityForbidden => "imported_execution_authority_forbidden",
            Self::OriginalSignatureFailed => "original_signature_failed",
        }
    }
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => f.write_str("evidence input is not valid UTF-8"),
            Self::InvalidJson(err) => write!(f, "invalid evidence JSON: {err}"),
            Self::NotAnObject => f.write_str("evidence record root must be a JSON object"),
            Self::UnsupportedVersion { found: Some(v) } => {
                write!(f, "unsupported_version: `{v}`")
            }
            Self::UnsupportedVersion { found: None } => {
                f.write_str("unsupported_version: missing or non-string schema_version")
            }
            Self::SchemaViolation { field, detail } => {
                write!(f, "schema violation at `{field}`: {detail}")
            }
            Self::UnknownCriticalExtension { extension } => {
                write!(f, "unknown critical extension `{extension}`")
            }
            Self::ImportRefRequired => {
                f.write_str("imported evidence requires non-empty authority.import_ref")
            }
            Self::ImportProvenanceRequired => {
                f.write_str("imported evidence requires import_provenance")
            }
            Self::LegacySourceRequiresImportedOrigin => {
                f.write_str("legacy_source requires authority.origin = \"imported\"")
            }
            Self::LegacyDigestMismatch { expected, actual } => write!(
                f,
                "legacy_source.original_sha256 mismatch: expected {expected}, got {actual}"
            ),
            Self::LegacyOriginalInvalid { detail } => {
                write!(f, "invalid legacy_source original bytes: {detail}")
            }
            Self::LegacyFieldMismatch { field } => {
                write!(
                    f,
                    "adapted field `{field}` does not match original 0.1 bytes"
                )
            }
            Self::ReservedLegacySourceMember { member } => {
                write!(f, "forbidden reserved legacy_source member `{member}`")
            }
            Self::LegacyAuthorityForbidden => {
                f.write_str("legacy 0.1 record must not carry an authority field")
            }
            Self::LegacyAliasPromoted => {
                f.write_str("legacy alias must not be promoted into subject.aliases")
            }
            Self::StatusIdMismatch { status, status_id } => write!(
                f,
                "result.status `{status}` disagrees with result.status_id {status_id}"
            ),
            Self::ExecutionOutcomeMismatch { status, outcome } => write!(
                f,
                "execution receipt result.status `{status}` disagrees with outcome `{outcome}`"
            ),
            Self::ImportedExecutionAuthorityForbidden => {
                f.write_str("imported evidence or legacy_source cannot grant execution authority")
            }
            Self::OriginalSignatureFailed => {
                f.write_str("imported record original signature verification failed")
            }
        }
    }
}

impl core::error::Error for EvidenceError {}

/// Map an OCSF compliance `status_id` (`0 | 1 | 2 | 3 | 99`) to its canonical status string.
#[must_use]
pub const fn status_from_status_id(status_id: i64) -> Option<&'static str> {
    match status_id {
        0 => Some("unknown"),
        1 => Some("pass"),
        2 => Some("warning"),
        3 => Some("fail"),
        99 => Some("other"),
        _ => None,
    }
}

/// Dispatch and verify raw evidence JSON bytes under the exact `schema_version` contract.
///
/// # Errors
///
/// Returns [`EvidenceError`] on invalid UTF-8/JSON, unsupported version, schema violation,
/// unknown critical extension, or semantic rule failure (`EC-01`..`EC-08`).
pub fn verify_evidence_bytes(
    raw: &[u8],
    sha256: impl Fn(&[u8]) -> Sha256Digest,
) -> Result<VerifiedEvidence, EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };

    // Exact schema_version dispatch BEFORE any schema or semantic validation.
    if let Some(ver_val) = obj.get("schema_version") {
        match ver_val {
            JsonValue::String(s) if s == EVIDENCE_SCHEMA_VERSION => {
                return verify_v02(obj, &value, &sha256);
            }
            JsonValue::String(other) => {
                return Err(EvidenceError::UnsupportedVersion {
                    found: Some(other.clone()),
                });
            }
            _ => {
                return Err(EvidenceError::UnsupportedVersion { found: None });
            }
        }
    }

    // Absent schema_version: select read-only 0.1 branch iff all 8 required 0.1 keys exist.
    if LEGACY_REQUIRED_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return verify_legacy_01(raw, obj, &value, &sha256);
    }

    Err(EvidenceError::UnsupportedVersion { found: None })
}

/// Reject imported evidence or `legacy_source` payloads presented at an execution boundary (EC-07).
///
/// # Errors
///
/// Returns [`EvidenceError::ImportedExecutionAuthorityForbidden`] when the payload carries
/// `authority.origin == "imported"` or a `legacy_source` field.
pub fn reject_execution_authority_from_evidence(raw: &[u8]) -> Result<(), EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    if obj.contains_key("legacy_source") {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    if let Some(JsonValue::Object(auth)) = obj.get("authority")
        && let Some(JsonValue::String(origin)) = auth.get("origin")
        && origin == "imported"
    {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    Ok(())
}

/// Losslessly adapt verified legacy 0.1 compliance record bytes into a 0.2 `compliance-assessment` record.
///
/// # Errors
///
/// Returns [`EvidenceError`] if `raw` is not a valid 0.1 record, `ctx.import_ref` is empty,
/// or `ctx.original_signature_check` is [`OriginalSignatureCheck::Failed`].
pub fn adapt_legacy_01_to_02(
    raw: &[u8],
    ctx: &LegacyImportContext,
    sha256: impl Fn(&[u8]) -> Sha256Digest,
) -> Result<JsonValue, EvidenceError> {
    if ctx.import_ref.is_empty() {
        return Err(EvidenceError::ImportRefRequired);
    }
    if ctx.original_signature_check == OriginalSignatureCheck::Failed {
        return Err(EvidenceError::OriginalSignatureFailed);
    }

    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref orig) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    if orig.contains_key("schema_version")
        || !LEGACY_REQUIRED_KEYS.iter().all(|k| orig.contains_key(*k))
    {
        return Err(EvidenceError::UnsupportedVersion { found: None });
    }
    let verified_01 = verify_legacy_01(raw, orig, &value, &sha256)?;

    let digest_hex = sha256(raw).to_hex();
    let orig_asset = require_obj(orig, "asset")?;
    let asset_id = require_str(orig_asset, "asset.asset_id", "asset_id")?;
    let orig_result = require_obj(orig, "result")?;
    let status_id = require_int(orig_result, "result.status_id", "status_id")?;
    let status = status_from_status_id(status_id).ok_or(EvidenceError::SchemaViolation {
        field: "result.status_id",
        detail: "must be 0, 1, 2, 3, or 99",
    })?;

    let mut subject = BTreeMap::new();
    subject.insert("kind".to_string(), JsonValue::String("asset".to_string()));
    subject.insert("id".to_string(), JsonValue::String(asset_id.to_string()));
    if let Some(aliases) = orig_asset.get("aliases")
        && let JsonValue::Array(items) = aliases
        && !items.is_empty()
    {
        subject.insert("legacy_aliases".to_string(), aliases.clone());
    }

    let mut authority = BTreeMap::new();
    authority.insert(
        "source".to_string(),
        JsonValue::String(ctx.authority_source.as_str().to_string()),
    );
    authority.insert(
        "executed_via".to_string(),
        JsonValue::String(ctx.executed_via.clone()),
    );
    authority.insert(
        "origin".to_string(),
        JsonValue::String(AuthorityOrigin::Imported.as_str().to_string()),
    );
    authority.insert(
        "import_ref".to_string(),
        JsonValue::String(ctx.import_ref.clone()),
    );

    let mut signature = BTreeMap::new();
    signature.insert(
        "signer".to_string(),
        JsonValue::String(ctx.import_signer.clone()),
    );
    signature.insert(
        "algorithm".to_string(),
        JsonValue::String(ctx.import_algorithm.clone()),
    );
    signature.insert(
        "digest".to_string(),
        JsonValue::String(ctx.import_digest.clone()),
    );

    let mut result = BTreeMap::new();
    result.insert("status".to_string(), JsonValue::String(status.to_string()));
    result.insert("status_id".to_string(), JsonValue::Int(status_id));

    let mut import_provenance = BTreeMap::new();
    import_provenance.insert(
        "imported_at".to_string(),
        JsonValue::String(ctx.imported_at.clone()),
    );
    import_provenance.insert(
        "importer".to_string(),
        JsonValue::String(ctx.importer.clone()),
    );
    import_provenance.insert(
        "source_contract_version".to_string(),
        JsonValue::String(LEGACY_SCHEMA_VERSION.to_string()),
    );
    import_provenance.insert(
        "original_signature_check".to_string(),
        JsonValue::String(ctx.original_signature_check.as_str().to_string()),
    );

    let mut legacy_source = BTreeMap::new();
    legacy_source.insert(
        "contract_version".to_string(),
        JsonValue::String(LEGACY_SCHEMA_VERSION.to_string()),
    );
    legacy_source.insert(
        "original_bytes_b64".to_string(),
        JsonValue::String(encode_standard(raw)),
    );
    legacy_source.insert("original_sha256".to_string(), JsonValue::String(digest_hex));
    legacy_source.insert(
        "original_signature".to_string(),
        orig.get("signature").cloned().unwrap_or(JsonValue::Null),
    );
    legacy_source.insert(
        "unmapped_fields".to_string(),
        JsonValue::Array(
            verified_01
                .unmapped_legacy_fields
                .into_iter()
                .map(JsonValue::String)
                .collect(),
        ),
    );

    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_string()),
    );
    out.insert(
        "record_id".to_string(),
        JsonValue::String(verified_01.record_id),
    );
    out.insert(
        "tenant_id".to_string(),
        JsonValue::String(verified_01.tenant_id),
    );
    out.insert("authority".to_string(), JsonValue::Object(authority));
    out.insert("critical_extensions".to_string(), JsonValue::Array(vec![]));
    out.insert("signature".to_string(), JsonValue::Object(signature));
    out.insert("subject".to_string(), JsonValue::Object(subject));
    out.insert(
        "profile".to_string(),
        JsonValue::String(EvidenceProfile::ComplianceAssessment.as_str().to_string()),
    );
    out.insert(
        "observation".to_string(),
        orig.get("observation").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert("result".to_string(), JsonValue::Object(result));
    out.insert(
        "policy_revision_digest".to_string(),
        orig.get("policy_revision_digest")
            .cloned()
            .unwrap_or(JsonValue::Null),
    );
    out.insert(
        "check".to_string(),
        orig.get("check").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert(
        "mappings".to_string(),
        orig.get("mappings").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert(
        "import_provenance".to_string(),
        JsonValue::Object(import_provenance),
    );
    out.insert(
        "legacy_source".to_string(),
        JsonValue::Object(legacy_source),
    );

    Ok(JsonValue::Object(out))
}

fn require_obj<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, EvidenceError> {
    match map.get(field) {
        Some(JsonValue::Object(o)) => Ok(o),
        _ => Err(EvidenceError::SchemaViolation {
            field,
            detail: "expected JSON object",
        }),
    }
}

fn require_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON string",
        }),
    }
}

fn require_int(
    map: &BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<i64, EvidenceError> {
    match map.get(key) {
        Some(JsonValue::Int(i)) => Ok(*i),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON integer",
        }),
    }
}

fn require_array<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a [JsonValue], EvidenceError> {
    match map.get(key) {
        Some(JsonValue::Array(items)) => Ok(items.as_slice()),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON array",
        }),
    }
}

fn validate_signature_obj(
    sig: &BTreeMap<String, JsonValue>,
    signer_path: &'static str,
    alg_path: &'static str,
    digest_path: &'static str,
) -> Result<(), EvidenceError> {
    let _ = require_str(sig, signer_path, "signer")?;
    let _ = require_str(sig, alg_path, "algorithm")?;
    let _ = require_str(sig, digest_path, "digest")?;
    Ok(())
}

fn validate_check_obj(check: &BTreeMap<String, JsonValue>) -> Result<(), EvidenceError> {
    let _ = require_str(check, "check.check_id", "check_id")?;
    let _ = require_str(check, "check.pack_id", "pack_id")?;
    let _ = require_str(check, "check.pack_version", "pack_version")?;
    Ok(())
}

fn validate_mappings_array(items: &[JsonValue]) -> Result<(), EvidenceError> {
    for item in items {
        let JsonValue::Object(m) = item else {
            return Err(EvidenceError::SchemaViolation {
                field: "mappings",
                detail: "each mapping entry must be a JSON object",
            });
        };
        let _ = require_str(m, "mappings.framework", "framework")?;
        let _ = require_str(m, "mappings.framework_version", "framework_version")?;
        let _ = require_str(m, "mappings.control_id", "control_id")?;
        let _ = require_str(m, "mappings.mapping_version", "mapping_version")?;
    }
    Ok(())
}

fn verify_legacy_01(
    raw: &[u8],
    obj: &BTreeMap<String, JsonValue>,
    full_value: &JsonValue,
    sha256: &impl Fn(&[u8]) -> Sha256Digest,
) -> Result<VerifiedEvidence, EvidenceError> {
    if obj.contains_key("authority") {
        return Err(EvidenceError::LegacyAuthorityForbidden);
    }

    let tenant_id = require_str(obj, "tenant_id", "tenant_id")?;
    let asset = require_obj(obj, "asset")?;
    let _ = require_str(asset, "asset.asset_id", "asset_id")?;
    if let Some(aliases_val) = asset.get("aliases") {
        let JsonValue::Array(aliases) = aliases_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "asset.aliases",
                detail: "expected JSON array",
            });
        };
        for alias in aliases {
            let JsonValue::Object(a) = alias else {
                return Err(EvidenceError::SchemaViolation {
                    field: "asset.aliases",
                    detail: "each alias must be a JSON object",
                });
            };
            let _ = require_str(a, "asset.aliases.namespace", "namespace")?;
            let _ = require_str(a, "asset.aliases.value", "value")?;
        }
    }

    let _ = require_str(obj, "policy_revision_digest", "policy_revision_digest")?;
    let check = require_obj(obj, "check")?;
    validate_check_obj(check)?;
    let mappings = require_array(obj, "mappings", "mappings")?;
    validate_mappings_array(mappings)?;

    let observation = require_obj(obj, "observation")?;
    let _ = require_str(observation, "observation.value", "value")?;
    let _ = require_str(observation, "observation.method", "method")?;
    let _ = require_str(observation, "observation.collected_at", "collected_at")?;

    let result = require_obj(obj, "result")?;
    let ocsf_uid = require_int(result, "result.ocsf_class_uid", "ocsf_class_uid")?;
    if ocsf_uid != 2003 {
        return Err(EvidenceError::SchemaViolation {
            field: "result.ocsf_class_uid",
            detail: "legacy 0.1 compliance record requires ocsf_class_uid == 2003",
        });
    }
    let status_id = require_int(result, "result.status_id", "status_id")?;
    if status_from_status_id(status_id).is_none() {
        return Err(EvidenceError::SchemaViolation {
            field: "result.status_id",
            detail: "must be 0, 1, 2, 3, or 99",
        });
    }

    let sig = require_obj(obj, "signature")?;
    validate_signature_obj(
        sig,
        "signature.signer",
        "signature.algorithm",
        "signature.digest",
    )?;

    let unmapped_legacy_fields: Vec<String> = obj
        .keys()
        .filter(|k| !LEGACY_REQUIRED_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    let digest_hex = sha256(raw).to_hex();

    Ok(VerifiedEvidence {
        branch: DispatchBranch::Legacy01,
        schema_version: LEGACY_SCHEMA_VERSION,
        profile: EvidenceProfile::ComplianceAssessment,
        record_id: format!("legacy-sha256:{digest_hex}"),
        tenant_id: tenant_id.to_string(),
        origin: AuthorityOrigin::Imported,
        record: full_value.clone(),
        unmapped_legacy_fields,
        ocsf_class_uid: Some(2003),
    })
}

fn verify_v02(
    obj: &BTreeMap<String, JsonValue>,
    full_value: &JsonValue,
    sha256: &impl Fn(&[u8]) -> Sha256Digest,
) -> Result<VerifiedEvidence, EvidenceError> {
    let record_id = require_str(obj, "record_id", "record_id")?;
    let tenant_id = require_str(obj, "tenant_id", "tenant_id")?;

    // Validate authority block
    let authority = require_obj(obj, "authority")?;
    let source = require_str(authority, "authority.source", "source")?;
    if source != "server" && source != "self" {
        return Err(EvidenceError::SchemaViolation {
            field: "authority.source",
            detail: "must be \"server\" or \"self\"",
        });
    }
    let _ = require_str(authority, "authority.executed_via", "executed_via")?;
    let origin = match require_str(authority, "authority.origin", "origin")? {
        "native" => AuthorityOrigin::Native,
        "imported" => AuthorityOrigin::Imported,
        _ => {
            return Err(EvidenceError::SchemaViolation {
                field: "authority.origin",
                detail: "must be \"native\" or \"imported\"",
            });
        }
    };

    // EC-01: critical_extensions must be an array of strings with no unknown entries.
    let crit_exts = require_array(obj, "critical_extensions", "critical_extensions")?;
    if let Some(ext) = crit_exts.first() {
        let JsonValue::String(name) = ext else {
            return Err(EvidenceError::SchemaViolation {
                field: "critical_extensions",
                detail: "each critical extension must be a string",
            });
        };
        return Err(EvidenceError::UnknownCriticalExtension {
            extension: name.clone(),
        });
    }

    // Validate signature and subject
    let sig = require_obj(obj, "signature")?;
    validate_signature_obj(
        sig,
        "signature.signer",
        "signature.algorithm",
        "signature.digest",
    )?;
    let subject = require_obj(obj, "subject")?;
    let _ = require_str(subject, "subject.kind", "kind")?;
    let _ = require_str(subject, "subject.id", "id")?;

    // Validate profile discriminator
    let profile_str = require_str(obj, "profile", "profile")?;
    let profile = EvidenceProfile::parse(profile_str).ok_or(EvidenceError::SchemaViolation {
        field: "profile",
        detail: "unknown evidence profile discriminator",
    })?;

    // Observation and result are required on every profile.
    let _ = require_obj(obj, "observation")?;
    let result = require_obj(obj, "result")?;
    let status = require_str(result, "result.status", "status")?;

    // EC-06: when result.status_id is present, it must agree with result.status.
    if let Some(status_id_val) = result.get("status_id") {
        let JsonValue::Int(status_id) = status_id_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "result.status_id",
                detail: "expected JSON integer",
            });
        };
        let expected_status =
            status_from_status_id(*status_id).ok_or(EvidenceError::SchemaViolation {
                field: "result.status_id",
                detail: "must be 0, 1, 2, 3, or 99",
            })?;
        if status != expected_status {
            return Err(EvidenceError::StatusIdMismatch {
                status: status.to_string(),
                status_id: *status_id,
            });
        }
    }

    // EC-02 & EC-08: imported origin requires non-empty import_ref and valid import_provenance.
    if origin == AuthorityOrigin::Imported {
        match authority.get("import_ref") {
            Some(JsonValue::String(s)) if !s.is_empty() => {}
            _ => return Err(EvidenceError::ImportRefRequired),
        }
        let prov = match obj.get("import_provenance") {
            Some(JsonValue::Object(p)) => p,
            _ => return Err(EvidenceError::ImportProvenanceRequired),
        };
        let _ = require_str(prov, "import_provenance.imported_at", "imported_at")?;
        let _ = require_str(prov, "import_provenance.importer", "importer")?;
        let _ = require_str(
            prov,
            "import_provenance.source_contract_version",
            "source_contract_version",
        )?;
        match require_str(
            prov,
            "import_provenance.original_signature_check",
            "original_signature_check",
        )? {
            "verified" | "unverifiable" => {}
            "failed" => return Err(EvidenceError::OriginalSignatureFailed),
            _ => {
                return Err(EvidenceError::SchemaViolation {
                    field: "import_provenance.original_signature_check",
                    detail: "must be verified, unverifiable, or failed",
                });
            }
        }
    }

    // Profile-specific required fields
    match profile {
        EvidenceProfile::ComplianceAssessment => {
            let _ = require_str(obj, "policy_revision_digest", "policy_revision_digest")?;
            let check = require_obj(obj, "check")?;
            validate_check_obj(check)?;
            let mappings = require_array(obj, "mappings", "mappings")?;
            validate_mappings_array(mappings)?;
            if !result.contains_key("status_id") {
                return Err(EvidenceError::SchemaViolation {
                    field: "result.status_id",
                    detail: "compliance-assessment requires result.status_id",
                });
            }
        }
        EvidenceProfile::InventoryObservation => {
            let _ = require_str(obj, "inventory_schema_version", "inventory_schema_version")?;
            let _ = require_str(obj, "snapshot_digest", "snapshot_digest")?;
        }
        EvidenceProfile::VulnerabilityFinding => {
            let _ = require_array(obj, "vulnerability_aliases", "vulnerability_aliases")?;
            let advisory = require_obj(obj, "advisory_source")?;
            let _ = require_str(advisory, "advisory_source.format", "format")?;
            let _ = require_str(advisory, "advisory_source.document_id", "document_id")?;
            let _ = require_str(advisory, "advisory_source.revision", "revision")?;
        }
        EvidenceProfile::ExecutionReceipt => {
            let _ = require_str(obj, "plan_digest", "plan_digest")?;
            let _ = require_str(obj, "step_id", "step_id")?;
            let _ = require_str(obj, "recovery_class", "recovery_class")?;
            let outcome = require_str(obj, "outcome", "outcome")?;
            if status != outcome {
                return Err(EvidenceError::ExecutionOutcomeMismatch {
                    status: status.to_string(),
                    outcome: outcome.to_string(),
                });
            }
        }
        EvidenceProfile::AttestationAppraisal => {
            let _ = require_str(obj, "evidence_format", "evidence_format")?;
            let _ = require_str(obj, "verifier_policy", "verifier_policy")?;
            let _ = require_str(obj, "appraised_at", "appraised_at")?;
        }
    }

    // EC-03, EC-04, EC-05: validate legacy_source if present.
    let mut unmapped_legacy_fields = Vec::new();
    if let Some(legacy_val) = obj.get("legacy_source") {
        if origin != AuthorityOrigin::Imported {
            return Err(EvidenceError::LegacySourceRequiresImportedOrigin);
        }
        let JsonValue::Object(legacy) = legacy_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source",
                detail: "expected JSON object",
            });
        };
        unmapped_legacy_fields = verify_legacy_source(obj, subject, result, legacy, sha256)?;
    }

    Ok(VerifiedEvidence {
        branch: DispatchBranch::Current02,
        schema_version: EVIDENCE_SCHEMA_VERSION,
        profile,
        record_id: record_id.to_string(),
        tenant_id: tenant_id.to_string(),
        origin,
        record: full_value.clone(),
        unmapped_legacy_fields,
        ocsf_class_uid: profile.ocsf_class_uid(),
    })
}

fn verify_legacy_source(
    outer: &BTreeMap<String, JsonValue>,
    subject: &BTreeMap<String, JsonValue>,
    outer_result: &BTreeMap<String, JsonValue>,
    legacy: &BTreeMap<String, JsonValue>,
    sha256: &impl Fn(&[u8]) -> Sha256Digest,
) -> Result<Vec<String>, EvidenceError> {
    // EC-05: reject reserved members fabricating authority or observation.
    for reserved in RESERVED_LEGACY_SOURCE_MEMBERS {
        if legacy.contains_key(reserved) {
            return Err(EvidenceError::ReservedLegacySourceMember {
                member: reserved.to_string(),
            });
        }
    }

    // EC-05: reject unknown legacy_source.critical_extensions.
    if let Some(crit_val) = legacy.get("critical_extensions") {
        let JsonValue::Array(items) = crit_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source.critical_extensions",
                detail: "expected JSON array",
            });
        };
        if let Some(item) = items.first() {
            let JsonValue::String(name) = item else {
                return Err(EvidenceError::SchemaViolation {
                    field: "legacy_source.critical_extensions",
                    detail: "each critical extension must be a string",
                });
            };
            return Err(EvidenceError::UnknownCriticalExtension {
                extension: name.clone(),
            });
        }
    }

    let contract_ver = require_str(legacy, "legacy_source.contract_version", "contract_version")?;
    if contract_ver != LEGACY_SCHEMA_VERSION {
        return Err(EvidenceError::SchemaViolation {
            field: "legacy_source.contract_version",
            detail: "must be \"0.1\"",
        });
    }

    let b64 = require_str(
        legacy,
        "legacy_source.original_bytes_b64",
        "original_bytes_b64",
    )?;
    let declared_sha256 = require_str(legacy, "legacy_source.original_sha256", "original_sha256")?;
    let original_sig = require_obj(legacy, "original_signature")?;
    validate_signature_obj(
        original_sig,
        "legacy_source.original_signature.signer",
        "legacy_source.original_signature.algorithm",
        "legacy_source.original_signature.digest",
    )?;

    // EC-04: decode base64, verify SHA-256, and re-validate original bytes under 0.1.
    let decoded_bytes = decode_standard(b64).map_err(|_| EvidenceError::LegacyOriginalInvalid {
        detail: "invalid base64 encoding",
    })?;
    let actual_sha256 = sha256(&decoded_bytes).to_hex();
    if actual_sha256 != declared_sha256 {
        return Err(EvidenceError::LegacyDigestMismatch {
            expected: declared_sha256.to_string(),
            actual: actual_sha256,
        });
    }

    let orig_text =
        core::str::from_utf8(&decoded_bytes).map_err(|_| EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes are not valid UTF-8",
        })?;
    let orig_val = mcj1::parse(orig_text).map_err(|_| EvidenceError::LegacyOriginalInvalid {
        detail: "decoded original bytes are not valid JSON",
    })?;
    let JsonValue::Object(ref orig_obj) = orig_val else {
        return Err(EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes root must be a JSON object",
        });
    };
    let orig_verified = verify_legacy_01(&decoded_bytes, orig_obj, &orig_val, sha256)?;

    // EC-05: verify field-map equality against original 0.1 bytes.
    if outer.get("tenant_id") != orig_obj.get("tenant_id") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "tenant_id" });
    }
    let orig_asset = require_obj(orig_obj, "asset")?;
    let orig_asset_id = require_str(orig_asset, "asset.asset_id", "asset_id")?;
    if subject.get("kind") != Some(&JsonValue::String("asset".to_string()))
        || subject.get("id") != Some(&JsonValue::String(orig_asset_id.to_string()))
    {
        return Err(EvidenceError::LegacyFieldMismatch { field: "subject" });
    }
    if outer.get("policy_revision_digest") != orig_obj.get("policy_revision_digest") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "policy_revision_digest",
        });
    }
    if outer.get("check") != orig_obj.get("check") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "check" });
    }
    if outer.get("mappings") != orig_obj.get("mappings") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "mappings" });
    }
    if outer.get("observation") != orig_obj.get("observation") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "observation",
        });
    }
    let orig_result = require_obj(orig_obj, "result")?;
    if outer_result.get("status_id") != orig_result.get("status_id") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "result.status_id",
        });
    }
    if legacy.get("original_signature") != orig_obj.get("signature") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.original_signature",
        });
    }

    // EC-05: legacy aliases must never be promoted into subject.aliases.
    if let Some(JsonValue::Array(orig_aliases)) = orig_asset.get("aliases")
        && let Some(JsonValue::Array(promoted_aliases)) = subject.get("aliases")
    {
        for orig_alias in orig_aliases {
            if let JsonValue::Object(oa) = orig_alias {
                let ons = oa.get("namespace");
                let oval = oa.get("value");
                for pa_val in promoted_aliases {
                    if let JsonValue::Object(pa) = pa_val
                        && pa.get("namespace") == ons
                        && pa.get("value") == oval
                    {
                        return Err(EvidenceError::LegacyAliasPromoted);
                    }
                }
            }
        }
    }

    Ok(orig_verified.unmapped_legacy_fields)
}
