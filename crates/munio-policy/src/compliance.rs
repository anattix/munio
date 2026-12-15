//! Compliance pack governance, distribution-rights admission, permitted claim templates,
//! retention/legal-hold arbitration, Evidence `0.2` projections, and deterministic OSCAL `1.2.x`
//! assessment-results export.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::sha256;
use munio_evidence::EVIDENCE_SCHEMA_VERSION;
use munio_evidence::verifier::EvidenceProfile;

use crate::error::PolicyError;

/// OSCAL specification version emitted by [`export_oscal_1_2_assessment_results`].
pub const OSCAL_VERSION: &str = "1.2.0";

/// Permitted distribution mode for a compliance pack in the Munio catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DistributionMode {
    /// Openly redistributable specification backed by a recorded distribution-rights review.
    BuiltInAuthoritative,
    /// Built-in technical control mappings and identifier references only; no copyrighted prose.
    BuiltInReferenceMapping,
    /// Customer supplies the licensed benchmark/standard; Munio ships neutral schema/adapters only.
    CustomerSuppliedAdapter,
    /// Draft pack blocked from publication until rights review completes.
    DraftBlockedPendingRightsReview,
}

impl DistributionMode {
    /// Canonical wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltInAuthoritative => "built-in-authoritative",
            Self::BuiltInReferenceMapping => "built-in-reference-mapping",
            Self::CustomerSuppliedAdapter => "customer-supplied-adapter",
            Self::DraftBlockedPendingRightsReview => "draft-blocked-pending-rights-review",
        }
    }
}

/// Admission status of a compliance pack in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PackStatus {
    /// Eligible for admission when its distribution-rights record is verified.
    Admitted,
    /// Blocked from publication until rights review completes.
    DraftBlocked,
}

/// Static compliance pack metadata entry in [`COMPLIANCE_PACK_CATALOG`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompliancePackSpec {
    /// Canonical pack identifier.
    pub pack_id: &'static str,
    /// Framework family label.
    pub framework: &'static str,
    /// Pinned framework version string.
    pub framework_version: &'static str,
    /// Permitted distribution mode.
    pub distribution_mode: DistributionMode,
    /// Current catalog status.
    pub status: PackStatus,
    /// Whether customer-facing output must forbid software-certification claims.
    pub forbids_software_certification_claim: bool,
}

/// Catalog of the 14 enterprise and healthcare compliance packs governed by Munio.
pub const COMPLIANCE_PACK_CATALOG: [CompliancePackSpec; 14] = [
    CompliancePackSpec {
        pack_id: "cis-benchmarks",
        framework: "CIS",
        framework_version: "8.0",
        distribution_mode: DistributionMode::CustomerSuppliedAdapter,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "anssi-guides",
        framework: "ANSSI",
        framework_version: "2024",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "nis2-directive",
        framework: "NIS2",
        framework_version: "EU-2022-2555",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "hds-referentiel",
        framework: "HDS",
        framework_version: "2.0",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "pci-dss-4",
        framework: "PCI-DSS",
        framework_version: "4.0.1",
        distribution_mode: DistributionMode::CustomerSuppliedAdapter,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "hipaa-security",
        framework: "HIPAA",
        framework_version: "45-CFR-164",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "nist-800-53",
        framework: "NIST-SP-800-53",
        framework_version: "5.1.1",
        distribution_mode: DistributionMode::BuiltInAuthoritative,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "nist-800-171",
        framework: "NIST-SP-800-171",
        framework_version: "3.0",
        distribution_mode: DistributionMode::BuiltInAuthoritative,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "iso-27001",
        framework: "ISO-IEC-27001",
        framework_version: "2022",
        distribution_mode: DistributionMode::CustomerSuppliedAdapter,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "soc2-tsc",
        framework: "SOC2-TSC",
        framework_version: "2017-2022",
        distribution_mode: DistributionMode::CustomerSuppliedAdapter,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "gdpr-technical",
        framework: "GDPR",
        framework_version: "EU-2016-679",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "bsi-grundschutz",
        framework: "BSI-IT-GRUNDSCHUTZ",
        framework_version: "2023",
        distribution_mode: DistributionMode::DraftBlockedPendingRightsReview,
        status: PackStatus::DraftBlocked,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "essential-eight",
        framework: "ACSC-ESSENTIAL-EIGHT",
        framework_version: "2023",
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
    CompliancePackSpec {
        pack_id: "disa-stig",
        framework: "DISA-STIG",
        framework_version: "2024",
        distribution_mode: DistributionMode::BuiltInAuthoritative,
        status: PackStatus::Admitted,
        forbids_software_certification_claim: true,
    },
];

/// Look up a compliance pack specification by canonical `pack_id`.
#[must_use]
pub fn lookup_compliance_pack(pack_id: &str) -> Option<&'static CompliancePackSpec> {
    COMPLIANCE_PACK_CATALOG
        .iter()
        .find(|spec| spec.pack_id == pack_id)
}

/// Distribution-rights review record required to admit a compliance pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionRightsRecord {
    /// Canonical rights record identifier.
    pub record_id: String,
    /// Target compliance pack identifier.
    pub pack_id: String,
    /// License or legal redistribution basis summary.
    pub license_basis: String,
    /// Reviewing principal who approved the rights record.
    pub reviewed_by: PrincipalId,
    /// Optional expiration timestamp (Unix epoch seconds).
    pub expires_at_epoch_seconds: Option<u64>,
    /// Whether verbatim third-party prose is legally redistributable under this record.
    pub third_party_prose_redistributable: bool,
}

/// Admit a compliance pack against the catalog, its [`DistributionRightsRecord`], and the ID-only
/// third-party prose guard.
///
/// # Errors
///
/// Fails closed with [`PolicyError::ComplianceAdmissionDenied`] if:
/// - `pack_id` is unknown,
/// - the pack status is [`PackStatus::DraftBlocked`] or its distribution mode is
///   [`DistributionMode::DraftBlockedPendingRightsReview`],
/// - `rights_record` is missing, malformed, targets a different pack, or is expired at
///   `now_epoch_seconds`, or
/// - `contains_third_party_prose` is `true` while the pack mode or rights record forbids prose
///   redistribution (ID-only guard).
pub fn admit_compliance_pack(
    pack_id: &str,
    rights_record: Option<&DistributionRightsRecord>,
    now_epoch_seconds: u64,
    contains_third_party_prose: bool,
) -> Result<&'static CompliancePackSpec, PolicyError> {
    let Some(spec) = lookup_compliance_pack(pack_id) else {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "unknown compliance pack `{pack_id}`"
        )));
    };
    if spec.status == PackStatus::DraftBlocked {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{pack_id}` is draft-blocked pending rights review"
        )));
    }

    let Some(rights) = rights_record else {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{pack_id}` requires an active distribution rights record"
        )));
    };
    if !is_canonical_identifier(&rights.record_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "rights_record.record_id",
            value: rights.record_id.clone(),
        });
    }
    if rights.pack_id != pack_id {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` applies to `{}`, not `{pack_id}`",
            rights.record_id, rights.pack_id
        )));
    }
    if rights.license_basis.trim().is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` is missing license_basis",
            rights.record_id
        )));
    }
    if let Some(exp) = rights.expires_at_epoch_seconds
        && now_epoch_seconds >= exp
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` expired at epoch {exp}",
            rights.record_id
        )));
    }

    // ID-only guard: reference-mapping and customer-supplied-adapter packs never ship verbatim
    // copyrighted third-party benchmark prose.
    let mode_allows_prose = spec.distribution_mode == DistributionMode::BuiltInAuthoritative;
    if contains_third_party_prose
        && (!mode_allows_prose || !rights.third_party_prose_redistributable)
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "pack `{pack_id}` forbids bundled third-party prose (ID-only mapping required)"
        )));
    }

    Ok(spec)
}

/// Permitted neutral wording template for compliance statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PermittedClaimTemplate {
    /// Technical configuration posture observation mapped to control identifiers.
    TechnicalControlAlignment,
    /// Cryptographically verifiable evidence export supporting customer audits.
    AuditEvidenceSupport,
}

/// Render a vetted, regulator-safe compliance statement and reject forbidden certification claims
/// (including HDS software-certification claims).
///
/// # Errors
///
/// Returns [`PolicyError::ComplianceAdmissionDenied`] if the pack is unknown, `claims_software_certification`
/// is `true`, or `custom_qualifier` contains forbidden certification wording.
pub fn render_permitted_claim(
    pack_id: &str,
    template: PermittedClaimTemplate,
    claims_software_certification: bool,
    custom_qualifier: Option<&str>,
) -> Result<String, PolicyError> {
    let Some(spec) = lookup_compliance_pack(pack_id) else {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "unknown compliance pack `{pack_id}`"
        )));
    };
    if claims_software_certification && spec.forbids_software_certification_claim {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "software certification claim is forbidden for `{}` (`{pack_id}`)",
            spec.framework
        )));
    }
    if let Some(qual) = custom_qualifier
        && contains_forbidden_certification_wording(qual)
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "qualifier for `{pack_id}` contains forbidden certification wording"
        )));
    }

    let base = match template {
        PermittedClaimTemplate::TechnicalControlAlignment => format!(
            "Technical control posture observation mapped to {} {} control identifiers (does not constitute software or organizational certification).",
            spec.framework, spec.framework_version
        ),
        PermittedClaimTemplate::AuditEvidenceSupport => format!(
            "Signed evidence export supporting customer-led {} {} audit preparation (does not constitute software or organizational certification).",
            spec.framework, spec.framework_version
        ),
    };
    Ok(match custom_qualifier {
        Some(q) if !q.trim().is_empty() => format!("{base} Scope: {}.", q.trim()),
        _ => base,
    })
}

fn contains_forbidden_certification_wording(raw: &str) -> bool {
    let mut normalized = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let folded = match ch {
            'À'..='Å' | 'à'..='å' => 'a',
            'Ç' | 'ç' => 'c',
            'È'..='Ë' | 'è'..='ë' => 'e',
            'Ì'..='Ï' | 'ì'..='ï' => 'i',
            'Ò'..='Ö' | 'ò'..='ö' => 'o',
            'Ù'..='Ü' | 'ù'..='ü' => 'u',
            '\u{0300}'..='\u{036F}' => continue,
            other => other.to_ascii_lowercase(),
        };
        if folded.is_ascii_alphanumeric() {
            normalized.push(folded);
        } else {
            normalized.push(' ');
        }
    }
    normalized.split_whitespace().any(|tok| {
        tok.starts_with("certif")
            || tok.starts_with("accredit")
            || tok.starts_with("homologu")
            || tok.starts_with("agree")
    })
}

/// Legal or regulatory retention obligation on a compliance or audit dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionObligation {
    /// Canonical obligation identifier (e.g. `hds.audit.retention`).
    pub obligation_id: String,
    /// Owning framework label.
    pub framework: String,
    /// Minimum retention duration in days (`>= 1`).
    pub min_retention_days: u32,
    /// Whether immutable audit trails forbid raw record erasure (requiring pseudonymization).
    pub audit_immutable: bool,
}

/// Active legal hold suspending erasure regardless of retention expiration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHold {
    /// Canonical legal hold identifier.
    pub hold_id: String,
    /// Issuing governance principal.
    pub issued_by: PrincipalId,
    /// Whether this hold is currently active.
    pub active: bool,
}

/// Outcome of GDPR erasure arbitration against active retention obligations and legal holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErasureOutcome {
    /// Deletion and erasure blocked fail-closed by an active legal hold.
    BlockedByLegalHold {
        /// Active hold identifier blocking erasure.
        hold_id: String,
    },
    /// Retention period is still active or audit immutability applies; erase PII by
    /// pseudonymization only while preserving the immutable audit chain.
    PseudonymizeOnly {
        /// Effective longest retention period in days.
        effective_retention_days: u32,
        /// Winning obligation identifier driving the longest retention.
        governing_obligation_id: String,
    },
    /// Retention period has elapsed with no legal hold and no immutability lock; full erasure allowed.
    PermittedErasure {
        /// Effective longest retention period that elapsed.
        effective_retention_days: u32,
    },
}

/// Resolve effective retention by **longest-wins** and arbitrate a GDPR erasure request against
/// legal holds and immutable audit-log constraints.
///
/// # Errors
///
/// Returns [`PolicyError::ComplianceAdmissionDenied`] if `obligations` is empty or any obligation
/// declares `min_retention_days == 0`.
pub fn arbitrate_retention_and_erasure(
    obligations: &[RetentionObligation],
    legal_holds: &[LegalHold],
    record_age_days: u32,
) -> Result<ErasureOutcome, PolicyError> {
    if obligations.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "at least one retention obligation must be supplied".to_owned(),
        ));
    }

    let mut winner: Option<(u32, &str)> = None;
    let mut any_immutable = false;

    for ob in obligations {
        if !is_canonical_identifier(&ob.obligation_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "obligation_id",
                value: ob.obligation_id.clone(),
            });
        }
        if ob.min_retention_days == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention obligation `{}` must declare min_retention_days >= 1",
                ob.obligation_id
            )));
        }
        if ob.audit_immutable {
            any_immutable = true;
        }
        winner = Some(match winner {
            None => (ob.min_retention_days, ob.obligation_id.as_str()),
            Some((best_days, best_id)) => match ob.min_retention_days.cmp(&best_days) {
                std::cmp::Ordering::Greater => (ob.min_retention_days, ob.obligation_id.as_str()),
                std::cmp::Ordering::Equal => (best_days, best_id.min(ob.obligation_id.as_str())),
                std::cmp::Ordering::Less => (best_days, best_id),
            },
        });
    }
    let Some((longest_days, governing_id)) = winner else {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "at least one retention obligation must be supplied".to_owned(),
        ));
    };

    // Validate all legal holds and select the deterministic lexicographically smallest active hold.
    let mut winning_hold: Option<&str> = None;
    for hold in legal_holds {
        if !is_canonical_identifier(&hold.hold_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "hold_id",
                value: hold.hold_id.clone(),
            });
        }
        if hold.active {
            winning_hold = Some(winning_hold.map_or(hold.hold_id.as_str(), |prev| {
                prev.min(hold.hold_id.as_str())
            }));
        }
    }
    if let Some(hold_id) = winning_hold {
        return Ok(ErasureOutcome::BlockedByLegalHold {
            hold_id: hold_id.to_owned(),
        });
    }

    if record_age_days < longest_days || any_immutable {
        Ok(ErasureOutcome::PseudonymizeOnly {
            effective_retention_days: longest_days,
            governing_obligation_id: governing_id.to_owned(),
        })
    } else {
        Ok(ErasureOutcome::PermittedErasure {
            effective_retention_days: longest_days,
        })
    }
}

/// Evaluation status for an individual compliance check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ComplianceCheckStatus {
    /// Control passed verification.
    Pass,
    /// Control failed verification.
    Fail,
    /// Control is not applicable to the target scope.
    NotApplicable,
    /// Control could not be evaluated deterministically.
    Unknown,
}

impl ComplianceCheckStatus {
    /// Canonical Evidence `0.2` wire status label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }

    /// Canonical OCSF / Evidence `0.2` numeric `status_id`.
    #[must_use]
    pub const fn status_id(self) -> i64 {
        match self {
            Self::Pass => 1,
            Self::Fail => 2,
            Self::NotApplicable => 3,
            Self::Unknown => 0,
        }
    }
}

/// Single compliance control mapping attached to an assessment result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlMapping {
    /// Framework identifier (e.g. `ANSSI`, `HDS`, `CIS`).
    pub framework: String,
    /// Pinned framework version.
    pub framework_version: String,
    /// Canonical control identifier (ID-only, no copyrighted prose).
    pub control_id: String,
    /// Mapping schema version.
    pub mapping_version: String,
}

/// Input compliance check outcome projected into Evidence `0.2` and OSCAL `1.2.x`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceCheckInput {
    /// Unique canonical evidence record identifier.
    pub record_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Assessed asset/device identifier.
    pub asset_id: String,
    /// SHA-256 digest of the evaluated policy revision.
    pub policy_revision_digest: Sha256Digest,
    /// Canonical pack identifier from [`COMPLIANCE_PACK_CATALOG`].
    pub pack_id: String,
    /// Pinned pack version string.
    pub pack_version: String,
    /// Canonical check identifier.
    pub check_id: String,
    /// RFC 3339 UTC timestamp string when the observation was collected.
    pub collected_at_rfc3339: String,
    /// Signer identifier for the Evidence `0.2` outer signature envelope.
    pub signer: String,
    /// Signature algorithm identifier (e.g. `ml-dsa-65`).
    pub signature_algorithm: String,
    /// Control mappings satisfied or evaluated by this check.
    pub mappings: Vec<ControlMapping>,
    /// Evaluation status.
    pub status: ComplianceCheckStatus,
}

fn is_evidence_token(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 256 && raw.bytes().all(|b| b.is_ascii_graphic())
}

/// Project a [`ComplianceCheckInput`] into a canonical Evidence `0.2` `compliance-assessment`
/// [`JsonValue`] ready for signing and verification with `munio-evidence`.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] or [`PolicyError::ComplianceAdmissionDenied`] if
/// identifiers are malformed or `mappings` is empty.
pub fn project_evidence_02_compliance_assessment(
    input: &ComplianceCheckInput,
) -> Result<JsonValue, PolicyError> {
    if input.tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: input.tenant_id.as_str().to_owned(),
        });
    }
    for (field, val) in [
        ("record_id", input.record_id.as_str()),
        ("asset_id", input.asset_id.as_str()),
        ("pack_id", input.pack_id.as_str()),
        ("signer", input.signer.as_str()),
        ("signature_algorithm", input.signature_algorithm.as_str()),
    ] {
        if !is_canonical_identifier(val) {
            return Err(PolicyError::InvalidIdentifier {
                field,
                value: val.to_owned(),
            });
        }
    }
    for (field, val) in [
        ("check_id", input.check_id.as_str()),
        ("pack_version", input.pack_version.as_str()),
        ("collected_at_rfc3339", input.collected_at_rfc3339.as_str()),
    ] {
        if !is_evidence_token(val) {
            return Err(PolicyError::InvalidIdentifier {
                field,
                value: val.to_owned(),
            });
        }
    }
    if input.mappings.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "compliance assessment requires at least one control mapping".to_owned(),
        ));
    }
    for m in &input.mappings {
        for (field, val) in [
            ("mappings.framework", m.framework.as_str()),
            ("mappings.framework_version", m.framework_version.as_str()),
            ("mappings.control_id", m.control_id.as_str()),
            ("mappings.mapping_version", m.mapping_version.as_str()),
        ] {
            if !is_evidence_token(val) {
                return Err(PolicyError::InvalidIdentifier {
                    field,
                    value: val.to_owned(),
                });
            }
        }
    }

    let mut root = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_owned()),
    );
    root.insert(
        "record_id".to_owned(),
        JsonValue::String(input.record_id.clone()),
    );
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(input.tenant_id.as_str().to_owned()),
    );

    let mut authority = BTreeMap::new();
    authority.insert("source".to_owned(), JsonValue::String("server".to_owned()));
    authority.insert(
        "executed_via".to_owned(),
        JsonValue::String("server-agent".to_owned()),
    );
    authority.insert("origin".to_owned(), JsonValue::String("native".to_owned()));
    authority.insert("import_ref".to_owned(), JsonValue::Null);
    root.insert("authority".to_owned(), JsonValue::Object(authority));

    root.insert(
        "critical_extensions".to_owned(),
        JsonValue::Array(Vec::new()),
    );

    let mut subject = BTreeMap::new();
    subject.insert("kind".to_owned(), JsonValue::String("asset".to_owned()));
    subject.insert("id".to_owned(), JsonValue::String(input.asset_id.clone()));
    root.insert("subject".to_owned(), JsonValue::Object(subject));

    root.insert(
        "profile".to_owned(),
        JsonValue::String(EvidenceProfile::ComplianceAssessment.as_str().to_owned()),
    );

    let mut observation = BTreeMap::new();
    observation.insert("method".to_owned(), JsonValue::String("agent".to_owned()));
    observation.insert(
        "collected_at".to_owned(),
        JsonValue::String(input.collected_at_rfc3339.clone()),
    );
    root.insert("observation".to_owned(), JsonValue::Object(observation));

    root.insert(
        "policy_revision_digest".to_owned(),
        JsonValue::String(format!("sha256:{}", input.policy_revision_digest.to_hex())),
    );

    let mut check = BTreeMap::new();
    check.insert(
        "check_id".to_owned(),
        JsonValue::String(input.check_id.clone()),
    );
    check.insert(
        "pack_id".to_owned(),
        JsonValue::String(input.pack_id.clone()),
    );
    check.insert(
        "pack_version".to_owned(),
        JsonValue::String(input.pack_version.clone()),
    );
    root.insert("check".to_owned(), JsonValue::Object(check));

    let mut mappings_arr = Vec::with_capacity(input.mappings.len());
    for m in &input.mappings {
        let mut mo = BTreeMap::new();
        mo.insert(
            "framework".to_owned(),
            JsonValue::String(m.framework.clone()),
        );
        mo.insert(
            "framework_version".to_owned(),
            JsonValue::String(m.framework_version.clone()),
        );
        mo.insert(
            "control_id".to_owned(),
            JsonValue::String(m.control_id.clone()),
        );
        mo.insert(
            "mapping_version".to_owned(),
            JsonValue::String(m.mapping_version.clone()),
        );
        mappings_arr.push(JsonValue::Object(mo));
    }
    root.insert("mappings".to_owned(), JsonValue::Array(mappings_arr));

    let mut result = BTreeMap::new();
    result.insert(
        "status".to_owned(),
        JsonValue::String(input.status.as_str().to_owned()),
    );
    result.insert(
        "status_id".to_owned(),
        JsonValue::Int(input.status.status_id()),
    );
    root.insert("result".to_owned(), JsonValue::Object(result));

    // Compute deterministic outer digest over payload skeleton before attaching signature block.
    let mut sig_skeleton = BTreeMap::new();
    sig_skeleton.insert("signer".to_owned(), JsonValue::String(input.signer.clone()));
    sig_skeleton.insert(
        "algorithm".to_owned(),
        JsonValue::String(input.signature_algorithm.clone()),
    );
    root.insert("signature".to_owned(), JsonValue::Object(sig_skeleton));

    let pre_canonical = JsonValue::Object(root.clone())
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let digest_hex = sha256(pre_canonical.as_bytes()).to_hex();

    let mut sig_full = BTreeMap::new();
    sig_full.insert("signer".to_owned(), JsonValue::String(input.signer.clone()));
    sig_full.insert(
        "algorithm".to_owned(),
        JsonValue::String(input.signature_algorithm.clone()),
    );
    sig_full.insert(
        "digest".to_owned(),
        JsonValue::String(format!("sha256:{digest_hex}")),
    );
    root.insert("signature".to_owned(), JsonValue::Object(sig_full));

    Ok(JsonValue::Object(root))
}

/// Deterministic OSCAL `1.2.x` assessment-results export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OscalExportBundle {
    /// Canonical MCJ-1 JSON representation of the OSCAL `assessment-results` document.
    pub canonical_json: String,
    /// SHA-256 digest of `canonical_json`.
    pub digest: Sha256Digest,
}

/// Export compliance check results into a deterministic OSCAL `1.2.0` `assessment-results`
/// canonical JSON document.
///
/// # Errors
///
/// Returns [`PolicyError`] if `export_id` is non-canonical, `checks` is empty, cross-tenant
/// records are mixed, or MCJ-1 canonicalization fails.
pub fn export_oscal_1_2_assessment_results(
    export_id: &str,
    tenant_id: TenantId,
    generated_at_rfc3339: &str,
    checks: &[ComplianceCheckInput],
) -> Result<OscalExportBundle, PolicyError> {
    if !is_canonical_identifier(export_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "export_id",
            value: export_id.to_owned(),
        });
    }
    if tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: tenant_id.as_str().to_owned(),
        });
    }
    if !is_evidence_token(generated_at_rfc3339) {
        return Err(PolicyError::InvalidIdentifier {
            field: "generated_at_rfc3339",
            value: generated_at_rfc3339.to_owned(),
        });
    }
    if checks.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "OSCAL export requires at least one compliance check result".to_owned(),
        ));
    }

    let mut sorted_checks: Vec<&ComplianceCheckInput> = checks.iter().collect();
    sorted_checks.sort_by(|a, b| a.record_id.cmp(&b.record_id));

    let mut observations = Vec::with_capacity(sorted_checks.len());
    let mut findings = Vec::with_capacity(sorted_checks.len());
    let mut seen_record_ids = std::collections::BTreeSet::new();

    for chk in sorted_checks {
        if chk.tenant_id != tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        for (field, val) in [
            ("record_id", chk.record_id.as_str()),
            ("asset_id", chk.asset_id.as_str()),
            ("pack_id", chk.pack_id.as_str()),
        ] {
            if !is_canonical_identifier(val) {
                return Err(PolicyError::InvalidIdentifier {
                    field,
                    value: val.to_owned(),
                });
            }
        }
        for (field, val) in [
            ("check_id", chk.check_id.as_str()),
            ("collected_at_rfc3339", chk.collected_at_rfc3339.as_str()),
        ] {
            if !is_evidence_token(val) {
                return Err(PolicyError::InvalidIdentifier {
                    field,
                    value: val.to_owned(),
                });
            }
        }
        if !seen_record_ids.insert(chk.record_id.as_str()) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate compliance check record_id `{}`",
                chk.record_id
            )));
        }
        let mut obs = BTreeMap::new();
        obs.insert("uuid".to_owned(), JsonValue::String(chk.record_id.clone()));
        obs.insert(
            "collected".to_owned(),
            JsonValue::String(chk.collected_at_rfc3339.clone()),
        );
        obs.insert(
            "methods".to_owned(),
            JsonValue::Array(vec![JsonValue::String("EXAMINE".to_owned())]),
        );
        obs.insert(
            "subject_asset".to_owned(),
            JsonValue::String(chk.asset_id.clone()),
        );
        observations.push(JsonValue::Object(obs));

        let state = match chk.status {
            ComplianceCheckStatus::Pass => "satisfied",
            ComplianceCheckStatus::Fail => "not-satisfied",
            ComplianceCheckStatus::NotApplicable => "not-applicable",
            ComplianceCheckStatus::Unknown => "undetermined",
        };
        let mut target = BTreeMap::new();
        target.insert(
            "target-id".to_owned(),
            JsonValue::String(chk.check_id.clone()),
        );
        let mut status_obj = BTreeMap::new();
        status_obj.insert("state".to_owned(), JsonValue::String(state.to_owned()));
        target.insert("status".to_owned(), JsonValue::Object(status_obj));

        let mut finding = BTreeMap::new();
        finding.insert(
            "uuid".to_owned(),
            JsonValue::String(format!("finding-{}", chk.record_id)),
        );
        finding.insert("pack-id".to_owned(), JsonValue::String(chk.pack_id.clone()));
        finding.insert("target".to_owned(), JsonValue::Object(target));
        finding.insert(
            "related-observations".to_owned(),
            JsonValue::Array(vec![JsonValue::String(chk.record_id.clone())]),
        );
        findings.push(JsonValue::Object(finding));
    }

    let mut metadata = BTreeMap::new();
    metadata.insert(
        "title".to_owned(),
        JsonValue::String("Munio Compliance Assessment Results".to_owned()),
    );
    metadata.insert(
        "last-modified".to_owned(),
        JsonValue::String(generated_at_rfc3339.to_owned()),
    );
    metadata.insert(
        "version".to_owned(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_owned()),
    );
    metadata.insert(
        "oscal-version".to_owned(),
        JsonValue::String(OSCAL_VERSION.to_owned()),
    );

    let mut result_entry = BTreeMap::new();
    result_entry.insert(
        "uuid".to_owned(),
        JsonValue::String(format!("result-{export_id}")),
    );
    result_entry.insert(
        "start".to_owned(),
        JsonValue::String(generated_at_rfc3339.to_owned()),
    );
    result_entry.insert(
        "tenant-id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    result_entry.insert("observations".to_owned(), JsonValue::Array(observations));
    result_entry.insert("findings".to_owned(), JsonValue::Array(findings));

    let mut ar = BTreeMap::new();
    ar.insert("uuid".to_owned(), JsonValue::String(export_id.to_owned()));
    ar.insert("metadata".to_owned(), JsonValue::Object(metadata));
    ar.insert(
        "results".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(result_entry)]),
    );

    let mut root = BTreeMap::new();
    root.insert("assessment-results".to_owned(), JsonValue::Object(ar));

    let canonical_json = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let digest = sha256(canonical_json.as_bytes());
    Ok(OscalExportBundle {
        canonical_json,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use munio_evidence::verifier::validate_evidence_schema_bytes;

    fn tenant_a() -> TenantId {
        match TenantId::parse("11111111-1111-4111-8111-111111111111") {
            Ok(id) => id,
            Err(err) => {
                assert!(err.to_string().is_empty(), "valid UUID must parse");
                TenantId::nil()
            }
        }
    }

    fn reviewer() -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse("legal-reviewer")?)
    }

    #[test]
    fn catalog_contains_14_packs_and_enforces_rights_and_prose_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(COMPLIANCE_PACK_CATALOG.len(), 14);
        assert_eq!(
            DistributionMode::BuiltInAuthoritative.as_str(),
            "built-in-authoritative"
        );
        assert_eq!(
            DistributionMode::CustomerSuppliedAdapter.as_str(),
            "customer-supplied-adapter"
        );

        let hds_rights = DistributionRightsRecord {
            record_id: "rights-hds-2026".to_owned(),
            pack_id: "hds-referentiel".to_owned(),
            license_basis: "ID-only technical reference mapping".to_owned(),
            reviewed_by: reviewer()?,
            expires_at_epoch_seconds: Some(2_000_000_000),
            third_party_prose_redistributable: false,
        };

        // Valid ID-only admission succeeds.
        assert!(
            admit_compliance_pack("hds-referentiel", Some(&hds_rights), 1_700_000_000, false)
                .is_ok()
        );

        // Attempting to bundle third-party prose fails closed.
        assert!(matches!(
            admit_compliance_pack("hds-referentiel", Some(&hds_rights), 1_700_000_000, true),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Expired rights record fails closed.
        assert!(matches!(
            admit_compliance_pack("hds-referentiel", Some(&hds_rights), 2_000_000_000, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Draft-blocked pack fails closed even with a rights record.
        let bsi_rights = DistributionRightsRecord {
            record_id: "rights-bsi-draft".to_owned(),
            pack_id: "bsi-grundschutz".to_owned(),
            license_basis: "pending".to_owned(),
            reviewed_by: reviewer()?,
            expires_at_epoch_seconds: None,
            third_party_prose_redistributable: false,
        };
        assert!(matches!(
            admit_compliance_pack("bsi-grundschutz", Some(&bsi_rights), 1_700_000_000, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn permitted_claim_templates_block_hds_software_certification() {
        let ok_claim = render_permitted_claim(
            "hds-referentiel",
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            Some("hospital-icu-fleet"),
        );
        assert!(ok_claim.is_ok());
        assert!(matches!(
            render_permitted_claim(
                "hds-referentiel",
                PermittedClaimTemplate::AuditEvidenceSupport,
                true,
                None,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            render_permitted_claim(
                "hds-referentiel",
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                Some("HDS Certified Platform"),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Accented French certification wording is folded and rejected.
        assert!(matches!(
            render_permitted_claim(
                "hds-referentiel",
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                Some("Logiciel agréé HDS"),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            render_permitted_claim(
                "hds-referentiel",
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                Some("Plateforme homologuée santé"),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
    }

    #[test]
    fn retention_longest_wins_and_legal_hold_overrides_erasure()
    -> Result<(), Box<dyn std::error::Error>> {
        let obligations = vec![
            RetentionObligation {
                obligation_id: "gdpr.short".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 90,
                audit_immutable: false,
            },
            RetentionObligation {
                obligation_id: "hds.audit".to_owned(),
                framework: "HDS".to_owned(),
                min_retention_days: 1095,
                audit_immutable: true,
            },
        ];
        // Multiple active holds choose lexicographically smallest hold_id deterministically.
        let active_holds = vec![
            LegalHold {
                hold_id: "hold-litigation-02".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
            LegalHold {
                hold_id: "hold-litigation-01".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
        ];

        assert_eq!(
            arbitrate_retention_and_erasure(&obligations, &active_holds, 2000),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-litigation-01".to_owned(),
            })
        );
        // Invalid obligation rejected even when an active legal hold is present.
        let invalid_obligations = vec![RetentionObligation {
            obligation_id: "BAD ID".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        }];
        assert!(matches!(
            arbitrate_retention_and_erasure(&invalid_obligations, &active_holds, 100),
            Err(PolicyError::InvalidIdentifier {
                field: "obligation_id",
                ..
            })
        ));
        assert_eq!(
            arbitrate_retention_and_erasure(&obligations, &[], 500),
            Ok(ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 1095,
                governing_obligation_id: "hds.audit".to_owned(),
            })
        );

        let mutable_only = vec![RetentionObligation {
            obligation_id: "short.mutable".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        }];
        assert_eq!(
            arbitrate_retention_and_erasure(&mutable_only, &[], 31),
            Ok(ErasureOutcome::PermittedErasure {
                effective_retention_days: 30,
            })
        );
        Ok(())
    }

    #[test]
    fn evidence_02_projection_validates_with_munio_evidence_and_oscal_is_deterministic() {
        let check = ComplianceCheckInput {
            record_id: "rec-policy-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-icu-01".to_owned(),
            policy_revision_digest: sha256(b"policy-rev-1"),
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0.0".to_owned(),
            check_id: "HDS-ENC-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-icu-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };

        let projected = match project_evidence_02_compliance_assessment(&check) {
            Ok(v) => v,
            Err(err) => {
                assert!(err.to_string().is_empty(), "projection must succeed");
                return;
            }
        };
        let raw_json = match projected.to_canonical_string() {
            Ok(s) => s,
            Err(err) => {
                assert!(err.to_string().is_empty(), "canonical json must succeed");
                return;
            }
        };
        let validated = validate_evidence_schema_bytes(raw_json.as_bytes());
        assert!(
            validated.is_ok(),
            "projected Evidence 0.2 compliance assessment must pass munio-evidence verifier: {validated:?}"
        );

        let oscal_a = export_oscal_1_2_assessment_results(
            "oscal-exp-01",
            tenant_a(),
            "2026-12-14T10:05:00Z",
            std::slice::from_ref(&check),
        );
        let oscal_b = export_oscal_1_2_assessment_results(
            "oscal-exp-01",
            tenant_a(),
            "2026-12-14T10:05:00Z",
            std::slice::from_ref(&check),
        );
        assert_eq!(oscal_a, oscal_b);
        if let Ok(bundle) = oscal_a {
            assert!(
                bundle
                    .canonical_json
                    .contains("\"oscal-version\":\"1.2.0\"")
            );
        }

        // Duplicate record_id rejected in OSCAL export.
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "oscal-exp-02",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                &[check.clone(), check.clone()],
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Invalid asset_id rejected in OSCAL export.
        let mut bad_check = check;
        bad_check.asset_id = "BAD ASSET".to_owned();
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "oscal-exp-03",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                &[bad_check],
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "asset_id",
                ..
            })
        ));
    }

    #[test]
    fn compliance_admission_claims_retention_and_exports_cover_all_error_and_status_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        // Remaining DistributionMode labels
        assert_eq!(
            DistributionMode::BuiltInReferenceMapping.as_str(),
            "built-in-reference-mapping"
        );
        assert_eq!(
            DistributionMode::DraftBlockedPendingRightsReview.as_str(),
            "draft-blocked-pending-rights-review"
        );

        // admit_compliance_pack error paths & BuiltInAuthoritative prose admission
        assert!(matches!(
            admit_compliance_pack("unknown-pack", None, 100, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            admit_compliance_pack("hds-referentiel", None, 100, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut rights = DistributionRightsRecord {
            record_id: "BAD RECORD".to_owned(),
            pack_id: "nist-800-53".to_owned(),
            license_basis: "Public domain NIST".to_owned(),
            reviewed_by: reviewer()?,
            expires_at_epoch_seconds: None,
            third_party_prose_redistributable: true,
        };
        assert!(matches!(
            admit_compliance_pack("nist-800-53", Some(&rights), 100, false),
            Err(PolicyError::InvalidIdentifier {
                field: "rights_record.record_id",
                ..
            })
        ));
        rights.record_id = "rights-nist-1".to_owned();
        rights.pack_id = "disa-stig".to_owned();
        assert!(matches!(
            admit_compliance_pack("nist-800-53", Some(&rights), 100, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        rights.pack_id = "nist-800-53".to_owned();
        rights.license_basis = "   ".to_owned();
        assert!(matches!(
            admit_compliance_pack("nist-800-53", Some(&rights), 100, false),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        rights.license_basis = "Public domain NIST".to_owned();
        assert!(admit_compliance_pack("nist-800-53", Some(&rights), 100, true).is_ok());
        rights.third_party_prose_redistributable = false;
        assert!(matches!(
            admit_compliance_pack("nist-800-53", Some(&rights), 100, true),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // render_permitted_claim unknown pack, AuditEvidenceSupport ok, None/blank qualifier, diacritics
        assert!(matches!(
            render_permitted_claim(
                "unknown-pack",
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                None
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let audit_claim = render_permitted_claim(
            "hds-referentiel",
            PermittedClaimTemplate::AuditEvidenceSupport,
            false,
            None,
        )?;
        assert!(audit_claim.contains("Signed evidence export"));
        assert!(!audit_claim.contains("Scope:"));
        let blank_qual = render_permitted_claim(
            "hds-referentiel",
            PermittedClaimTemplate::AuditEvidenceSupport,
            false,
            Some("   "),
        )?;
        assert_eq!(blank_qual, audit_claim);
        // Exercise all diacritic folding arms + combining mark stripping
        for bad_qual in [
            "Accre\u{0301}dite",
            "Àccredité",
            "Çertifié",
            "Èxpert homologué",
            "certÌfied",
            "hÒmologué",
            "homologÙe",
        ] {
            assert!(matches!(
                render_permitted_claim(
                    "hds-referentiel",
                    PermittedClaimTemplate::TechnicalControlAlignment,
                    false,
                    Some(bad_qual),
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // arbitrate_retention_and_erasure error paths & tie-breakers
        assert!(matches!(
            arbitrate_retention_and_erasure(&[], &[], 10),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let zero_ob = vec![RetentionObligation {
            obligation_id: "ob.zero".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 0,
            audit_immutable: false,
        }];
        assert!(matches!(
            arbitrate_retention_and_erasure(&zero_ob, &[], 10),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Equal retention tie-breaker chooses lexicographically smaller obligation_id
        let tied_obs = vec![
            RetentionObligation {
                obligation_id: "ob.z".to_owned(),
                framework: "F1".to_owned(),
                min_retention_days: 365,
                audit_immutable: false,
            },
            RetentionObligation {
                obligation_id: "ob.a".to_owned(),
                framework: "F2".to_owned(),
                min_retention_days: 365,
                audit_immutable: false,
            },
        ];
        assert_eq!(
            arbitrate_retention_and_erasure(&tied_obs, &[], 100),
            Ok(ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id: "ob.a".to_owned(),
            })
        );
        // Invalid hold_id rejected; inactive hold ignored; larger active hold does not replace smaller
        let bad_hold = vec![LegalHold {
            hold_id: "BAD HOLD".to_owned(),
            issued_by: reviewer()?,
            active: false,
        }];
        assert!(matches!(
            arbitrate_retention_and_erasure(&tied_obs, &bad_hold, 400),
            Err(PolicyError::InvalidIdentifier {
                field: "hold_id",
                ..
            })
        ));
        let ordered_holds = vec![
            LegalHold {
                hold_id: "hold-00-inactive".to_owned(),
                issued_by: reviewer()?,
                active: false,
            },
            LegalHold {
                hold_id: "hold-01".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
            LegalHold {
                hold_id: "hold-99".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
        ];
        assert_eq!(
            arbitrate_retention_and_erasure(&tied_obs, &ordered_holds, 400),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-01".to_owned(),
            })
        );

        // ComplianceCheckStatus all variants
        for (st, label, id) in [
            (ComplianceCheckStatus::Pass, "pass", 1),
            (ComplianceCheckStatus::Fail, "fail", 2),
            (ComplianceCheckStatus::NotApplicable, "not_applicable", 3),
            (ComplianceCheckStatus::Unknown, "unknown", 0),
        ] {
            assert_eq!(st.as_str(), label);
            assert_eq!(st.status_id(), id);
        }

        // project_evidence_02_compliance_assessment error paths
        let base_check = ComplianceCheckInput {
            record_id: "rec-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-01".to_owned(),
            policy_revision_digest: sha256(b"rev"),
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0.0".to_owned(),
            check_id: "CHK-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Fail,
        };
        let nil_check = ComplianceCheckInput {
            tenant_id: TenantId::nil(),
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(&nil_check),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        let bad_rec = ComplianceCheckInput {
            record_id: "BAD REC".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(&bad_rec),
            Err(PolicyError::InvalidIdentifier {
                field: "record_id",
                ..
            })
        ));
        let bad_tok = ComplianceCheckInput {
            check_id: "bad check id".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(&bad_tok),
            Err(PolicyError::InvalidIdentifier {
                field: "check_id",
                ..
            })
        ));
        let empty_maps = ComplianceCheckInput {
            mappings: Vec::new(),
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(&empty_maps),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let bad_map = ComplianceCheckInput {
            mappings: vec![ControlMapping {
                framework: "BAD FRAMEWORK".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(&bad_map),
            Err(PolicyError::InvalidIdentifier {
                field: "mappings.framework",
                ..
            })
        ));

        // export_oscal_1_2_assessment_results error paths and all 4 statuses
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "BAD EXPORT",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                std::slice::from_ref(&base_check),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "export_id",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "exp-1",
                TenantId::nil(),
                "2026-12-14T10:05:00Z",
                std::slice::from_ref(&base_check),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "exp-1",
                tenant_a(),
                "bad timestamp",
                std::slice::from_ref(&base_check),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "generated_at_rfc3339",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results("exp-1", tenant_a(), "2026-12-14T10:05:00Z", &[]),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let other_tid = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let cross_chk = ComplianceCheckInput {
            tenant_id: other_tid,
            ..base_check.clone()
        };
        assert_eq!(
            export_oscal_1_2_assessment_results(
                "exp-1",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                &[cross_chk],
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        let bad_chk_tok = ComplianceCheckInput {
            check_id: "BAD CHECK".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "exp-1",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                &[bad_chk_tok],
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "check_id",
                ..
            })
        ));

        let all_status_checks = vec![
            ComplianceCheckInput {
                record_id: "rec-1".to_owned(),
                status: ComplianceCheckStatus::Pass,
                ..base_check.clone()
            },
            ComplianceCheckInput {
                record_id: "rec-2".to_owned(),
                status: ComplianceCheckStatus::Fail,
                ..base_check.clone()
            },
            ComplianceCheckInput {
                record_id: "rec-3".to_owned(),
                status: ComplianceCheckStatus::NotApplicable,
                ..base_check.clone()
            },
            ComplianceCheckInput {
                record_id: "rec-4".to_owned(),
                status: ComplianceCheckStatus::Unknown,
                ..base_check
            },
        ];
        let bundle = export_oscal_1_2_assessment_results(
            "exp-all",
            tenant_a(),
            "2026-12-14T10:05:00Z",
            &all_status_checks,
        )?;
        assert!(bundle.canonical_json.contains("\"satisfied\""));
        assert!(bundle.canonical_json.contains("\"not-satisfied\""));
        assert!(bundle.canonical_json.contains("\"not-applicable\""));
        assert!(bundle.canonical_json.contains("\"undetermined\""));
        Ok(())
    }

    #[test]
    fn compliance_claim_qualifier_and_retention_exact_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        // Catalog invariant: DraftBlocked status and DraftBlockedPendingRightsReview mode stay coupled.
        for spec in COMPLIANCE_PACK_CATALOG {
            assert_eq!(
                spec.status == PackStatus::DraftBlocked,
                spec.distribution_mode == DistributionMode::DraftBlockedPendingRightsReview
            );
        }

        // Non-empty qualifier renders explicit Scope suffix; blank qualifier omits it.
        let with_scope = render_permitted_claim(
            "hds-referentiel",
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            Some("  production fleet  "),
        )?;
        assert!(with_scope.ends_with("Scope: production fleet."));
        let blank_scope = render_permitted_claim(
            "hds-referentiel",
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            Some("   "),
        )?;
        assert!(!blank_scope.contains("Scope:"));

        // Tie-breaking on equal retention days picks lexicographically smallest obligation_id
        // regardless of input order, and exact boundary record_age_days == longest_days allows
        // erasure when no immutability lock or legal hold applies.
        let ob_a = RetentionObligation {
            obligation_id: "alpha.ret".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 365,
            audit_immutable: false,
        };
        let ob_b = RetentionObligation {
            obligation_id: "beta.ret".to_owned(),
            framework: "NIS2".to_owned(),
            min_retention_days: 365,
            audit_immutable: false,
        };
        let ob_short = RetentionObligation {
            obligation_id: "aaa.short".to_owned(),
            framework: "SHORT".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        };
        assert_eq!(
            arbitrate_retention_and_erasure(
                &[ob_b.clone(), ob_a.clone(), ob_short.clone()],
                &[],
                100
            )?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id: "alpha.ret".to_owned(),
            }
        );
        assert_eq!(
            arbitrate_retention_and_erasure(&[ob_a, ob_b.clone(), ob_short], &[], 100)?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id: "alpha.ret".to_owned(),
            }
        );
        assert_eq!(
            arbitrate_retention_and_erasure(&[ob_b], &[], 365)?,
            ErasureOutcome::PermittedErasure {
                effective_retention_days: 365,
            }
        );
        Ok(())
    }
}
