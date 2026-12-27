//! Compliance pack governance, distribution-rights admission, permitted claim templates,
//! retention/legal-hold arbitration, Evidence `0.2` projections, and deterministic OSCAL `1.2.x`
//! assessment-results export.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_EVIDENCE_OUTER_SIGNING_V1, DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG, DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
    DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG, DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG,
    DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG, DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG,
    DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};
use munio_crypto::digest::{try_sha256, try_sha256_domain};
use munio_evidence::EVIDENCE_SCHEMA_VERSION;
use munio_evidence::base64::encode_standard;
use munio_evidence::verifier::{EvidenceProfile, MAX_SIGNATURE_VALUE_BYTES};

use crate::error::PolicyError;

/// OSCAL specification version emitted by [`export_oscal_1_2_assessment_results`].
pub const OSCAL_VERSION: &str = "1.2.3";

/// Namespace URI for Munio-specific OSCAL `props` entries.
pub const MUNIO_OSCAL_NS: &str = "https://anattix.github.io/munio/ns/oscal";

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
    /// Optional owning tenant identifier scoping this rights record.
    ///
    /// Required (`Some(non_nil)`) for [`DistributionMode::CustomerSuppliedAdapter`] packs so
    /// customer-licensed benchmarks cannot be shared across tenants; `None` denotes a shared
    /// catalog-wide rights record for built-in packs.
    pub tenant_id: Option<TenantId>,
    /// Target compliance pack identifier.
    pub pack_id: String,
    /// Pinned catalog framework version bound by this rights review.
    pub framework_version: String,
    /// Permitted distribution mode bound by this rights review.
    pub distribution_mode: DistributionMode,
    /// License or legal redistribution basis summary.
    pub license_basis: String,
    /// Reviewing principal who approved the rights record.
    pub reviewed_by: PrincipalId,
    /// Issuance timestamp (Unix epoch seconds, must be `>= 1`) when this rights record takes
    /// effect.
    pub issued_at_epoch_seconds: u64,
    /// Required finite expiration timestamp (Unix epoch seconds, strictly greater than
    /// `issued_at_epoch_seconds` and within [`MAX_RIGHTS_TOKEN_LIFETIME_SECS`]).
    ///
    /// Every compliance pack (built-in and customer-supplied) requires a finite bounded lifetime
    /// so admitted rights tokens cannot persist indefinitely without periodic re-review or
    /// authoritative revocation checks via [`DistributionRightsRevocationChecker`].
    pub expires_at_epoch_seconds: Option<u64>,
    /// Whether verbatim third-party prose is legally redistributable under this record.
    pub third_party_prose_redistributable: bool,
    /// Domain-separated SHA-256 digest of the approved pack control manifest computed by
    /// [`compute_pack_control_manifest_digest`].
    pub control_manifest_digest: Sha256Digest,
    /// Detached cryptographic signature computed over [`Self::canonical_payload_digest`].
    pub signature_bytes: Vec<u8>,
}

impl DistributionRightsRecord {
    /// Compute the deterministic domain-separated SHA-256 digest of the signable fields of this
    /// rights record under [`DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG`].
    ///
    /// Covers `record_id`, `tenant_id`, `pack_id`, `framework_version`, `distribution_mode`,
    /// `license_basis`, `reviewed_by`, `issued_at_epoch_seconds`, `expires_at_epoch_seconds`,
    /// `third_party_prose_redistributable`, and `control_manifest_digest` in canonical MCJ-1 form
    /// (excluding `signature_bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Mcj1`] or [`PolicyError::Digest`] if canonicalization or digest
    /// computation fails.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        let mut root = BTreeMap::new();
        root.insert(
            "record_id".to_owned(),
            JsonValue::String(self.record_id.clone()),
        );
        root.insert(
            "tenant_id".to_owned(),
            match &self.tenant_id {
                Some(tid) => JsonValue::String(tid.as_str().to_owned()),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "pack_id".to_owned(),
            JsonValue::String(self.pack_id.clone()),
        );
        root.insert(
            "framework_version".to_owned(),
            JsonValue::String(self.framework_version.clone()),
        );
        root.insert(
            "distribution_mode".to_owned(),
            JsonValue::String(self.distribution_mode.as_str().to_owned()),
        );
        root.insert(
            "license_basis".to_owned(),
            JsonValue::String(self.license_basis.clone()),
        );
        root.insert(
            "reviewed_by".to_owned(),
            JsonValue::String(self.reviewed_by.as_str().to_owned()),
        );
        root.insert(
            "issued_at_epoch_seconds".to_owned(),
            JsonValue::String(self.issued_at_epoch_seconds.to_string()),
        );
        root.insert(
            "expires_at_epoch_seconds".to_owned(),
            match self.expires_at_epoch_seconds {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        root.insert(
            "third_party_prose_redistributable".to_owned(),
            JsonValue::Bool(self.third_party_prose_redistributable),
        );
        root.insert(
            "control_manifest_digest".to_owned(),
            JsonValue::String(self.control_manifest_digest.to_hex()),
        );
        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_DISTRIBUTION_RIGHTS_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }
}

/// Maximum permitted lifetime (366 days in seconds) for any [`DistributionRightsRecord`] token.
///
/// Enforced for both built-in and customer-supplied compliance packs so admission tokens cannot
/// remain valid indefinitely without re-review or revocation checks.
pub const MAX_RIGHTS_TOKEN_LIFETIME_SECS: u64 = 366 * 86_400;

/// Maximum permitted future clock skew (5 minutes in seconds) when validating evidence collection
/// and OSCAL export generation timestamps against `now_epoch_seconds`.
pub const MAX_EVIDENCE_CLOCK_SKEW_SECS: u64 = 300;

/// Cryptographic verifier authenticating [`DistributionRightsRecord`] admission artifacts.
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT merely accept any key in a global trusted-key set.
/// Implementations MUST:
/// 1. Authenticate `record.signature_bytes` cryptographically over `payload_digest` against the
///    trusted public key(s) bound to `record.reviewed_by`.
/// 2. Verify that `record.reviewed_by` is explicitly authorized to approve distribution rights
///    for `(record.tenant_id, record.pack_id, record.framework_version, record.distribution_mode)`.
///    In particular, a reviewer authorized only for a single tenant or built-in pack MUST NOT be
///    accepted for another tenant or distribution mode.
/// 3. Reject signatures minted for another role/domain, tenant, pack, or reviewer.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait DistributionRightsVerifier {
    /// Verify `record.signature_bytes` over `payload_digest` on behalf of `record.reviewed_by`
    /// and enforce tenant/pack/mode reviewer authorization.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the reviewer is unauthorized for
    /// `(record.tenant_id, record.pack_id, record.framework_version, record.distribution_mode)`
    /// or the cryptographic signature fails verification.
    fn verify_rights_signature(
        &self,
        record: &DistributionRightsRecord,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Authoritative revocation source consulted when admitting or using compliance pack rights
/// tokens.
///
/// # Cache and Refresh Semantics
///
/// Production implementations MUST fail closed if the authoritative revocation source is
/// unreachable or if a cached revocation list exceeds its configured freshness TTL. Withdrawals
/// MUST take effect within the configured refresh interval (and immediately on synchronous
/// checks), denying both revoked `rights_record_id` tokens and revoked `reviewed_by` principals
/// for `(pack_id, tenant_id)`.
pub trait DistributionRightsRevocationChecker {
    /// Confirm that `rights_record_id` (approved by `reviewed_by` for `pack_id` and optional
    /// `tenant_id`) has not been withdrawn as of `now_epoch_seconds`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the rights record or reviewer has
    /// been revoked, or if revocation freshness cannot be established (fail closed).
    fn verify_not_revoked(
        &self,
        rights_record_id: &str,
        pack_id: &str,
        tenant_id: Option<&TenantId>,
        reviewed_by: &PrincipalId,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError>;
}

/// Inspected compliance pack control entry evaluated by
/// [`admit_compliance_pack_with_revocation`]'s ID-only third-party prose guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackControlContent<'a> {
    /// Canonical control identifier referenced by this pack entry.
    pub control_id: &'a str,
    /// Optional verbatim third-party benchmark/standard prose bundled with this control.
    ///
    /// Any `Some(prose)` with non-whitespace content triggers the ID-only redistribution guard.
    pub verbatim_third_party_prose: Option<&'a str>,
}

/// Maximum number of inspected control entries admitted in a single compliance pack manifest.
pub const MAX_PACK_CONTROLS: usize = 2048;

/// Compute the deterministic domain-separated SHA-256 digest of a compliance pack control
/// manifest under [`DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG`] for signing inside
/// [`DistributionRightsRecord::control_manifest_digest`].
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::ComplianceAdmissionDenied`],
/// [`PolicyError::BoundExceeded`], [`PolicyError::Mcj1`], or [`PolicyError::Digest`] if
/// `pack_id`, `framework_version`, or `pack_controls` fails validation.
pub fn compute_pack_control_manifest_digest(
    pack_id: &str,
    framework_version: &str,
    pack_controls: &[PackControlContent<'_>],
) -> Result<Sha256Digest, PolicyError> {
    if !is_canonical_identifier(pack_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "pack_id",
            value: pack_id.to_owned(),
        });
    }
    if !is_evidence_token(framework_version) {
        return Err(PolicyError::InvalidIdentifier {
            field: "framework_version",
            value: framework_version.to_owned(),
        });
    }
    let (digest, _, _) = compute_pack_control_manifest(pack_id, framework_version, pack_controls)?;
    Ok(digest)
}

/// Compute the deterministic domain-separated control-manifest digest and inspected control set
/// for a compliance pack under [`DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG`].
fn compute_pack_control_manifest(
    pack_id: &str,
    framework_version: &str,
    pack_controls: &[PackControlContent<'_>],
) -> Result<(Sha256Digest, BTreeSet<String>, bool), PolicyError> {
    if pack_controls.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{pack_id}` must supply at least one inspected control"
        )));
    }
    if pack_controls.len() > MAX_PACK_CONTROLS {
        return Err(PolicyError::BoundExceeded {
            collection: "pack_controls",
            max: MAX_PACK_CONTROLS,
            found: pack_controls.len(),
        });
    }

    let mut ordered_controls: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let mut contains_third_party_prose = false;
    for control in pack_controls {
        if !is_evidence_token(control.control_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "pack_controls.control_id",
                value: control.control_id.to_owned(),
            });
        }
        let non_empty_prose = control
            .verbatim_third_party_prose
            .filter(|prose| !prose.trim().is_empty());
        if non_empty_prose.is_some() {
            contains_third_party_prose = true;
        }
        if ordered_controls
            .insert(control.control_id, non_empty_prose)
            .is_some()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate control_id `{}` in compliance pack `{pack_id}`",
                control.control_id
            )));
        }
    }

    let mut inspected_control_ids = BTreeSet::new();
    let mut controls_json = Vec::with_capacity(ordered_controls.len());
    for (control_id, prose) in ordered_controls {
        inspected_control_ids.insert(control_id.to_owned());
        let mut entry = BTreeMap::new();
        entry.insert(
            "control_id".to_owned(),
            JsonValue::String(control_id.to_owned()),
        );
        entry.insert("prose_present".to_owned(), JsonValue::Bool(prose.is_some()));
        let prose_sha256 = match prose {
            Some(text) => {
                let digest = try_sha256(text.as_bytes()).map_err(PolicyError::Digest)?;
                JsonValue::String(format!("sha256:{}", digest.to_hex()))
            }
            None => JsonValue::Null,
        };
        entry.insert("prose_sha256".to_owned(), prose_sha256);
        controls_json.push(JsonValue::Object(entry));
    }

    let mut root = BTreeMap::new();
    root.insert("pack_id".to_owned(), JsonValue::String(pack_id.to_owned()));
    root.insert(
        "framework_version".to_owned(),
        JsonValue::String(framework_version.to_owned()),
    );
    root.insert("controls".to_owned(), JsonValue::Array(controls_json));
    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let manifest_digest = try_sha256_domain(
        DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG,
        canonical.as_bytes(),
    )
    .map_err(PolicyError::Digest)?;
    Ok((
        manifest_digest,
        inspected_control_ids,
        contains_third_party_prose,
    ))
}

/// Sealed admission token proving a compliance pack passed
/// [`admit_compliance_pack_with_revocation`] with a verified, non-expired, non-revoked
/// [`DistributionRightsRecord`] and the ID-only third-party prose guard.
///
/// The token retains the underlying rights-record expiration, prose-redistribution flag, and a
/// domain-separated digest plus exact set of inspected control identifiers so downstream exporters
/// and pack loaders can bind runtime artifacts to the exact inspected pack manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedCompliancePack {
    spec: &'static CompliancePackSpec,
    rights_record_id: String,
    tenant_id: Option<TenantId>,
    reviewed_by: PrincipalId,
    issued_at_epoch_seconds: u64,
    expires_at_epoch_seconds: Option<u64>,
    third_party_prose_redistributable: bool,
    inspected_control_manifest_digest: Sha256Digest,
    inspected_control_ids: BTreeSet<String>,
}

const fn is_spec_admissible(spec: &CompliancePackSpec) -> bool {
    matches!(spec.status, PackStatus::Admitted)
        && !matches!(
            spec.distribution_mode,
            DistributionMode::DraftBlockedPendingRightsReview
        )
}

impl AdmittedCompliancePack {
    /// Static catalog specification for the admitted compliance pack.
    #[must_use]
    pub const fn spec(&self) -> &'static CompliancePackSpec {
        self.spec
    }

    /// Canonical pack identifier.
    #[must_use]
    pub const fn pack_id(&self) -> &'static str {
        self.spec.pack_id
    }

    /// Framework family label.
    #[must_use]
    pub const fn framework(&self) -> &'static str {
        self.spec.framework
    }

    /// Pinned catalog framework version string.
    #[must_use]
    pub const fn framework_version(&self) -> &'static str {
        self.spec.framework_version
    }

    /// Canonical identifier of the verified [`DistributionRightsRecord`] that admitted this pack.
    #[must_use]
    pub fn rights_record_id(&self) -> &str {
        &self.rights_record_id
    }

    /// Optional owning tenant identifier carried from the admitting [`DistributionRightsRecord`].
    #[must_use]
    pub const fn tenant_id(&self) -> Option<&TenantId> {
        self.tenant_id.as_ref()
    }

    /// Authenticated reviewing principal carried from the admitting [`DistributionRightsRecord`].
    #[must_use]
    pub const fn reviewed_by(&self) -> &PrincipalId {
        &self.reviewed_by
    }

    /// Issuance timestamp (Unix epoch seconds) carried from the admitting
    /// [`DistributionRightsRecord`].
    #[must_use]
    pub const fn issued_at_epoch_seconds(&self) -> u64 {
        self.issued_at_epoch_seconds
    }

    /// Optional expiration timestamp (Unix epoch seconds) carried from the admitting
    /// [`DistributionRightsRecord`].
    #[must_use]
    pub const fn expires_at_epoch_seconds(&self) -> Option<u64> {
        self.expires_at_epoch_seconds
    }

    /// Whether the admitting [`DistributionRightsRecord`] permitted verbatim third-party prose
    /// redistribution.
    #[must_use]
    pub const fn third_party_prose_redistributable(&self) -> bool {
        self.third_party_prose_redistributable
    }

    /// Domain-separated SHA-256 digest of the inspected compliance pack control manifest under
    /// [`DOMAIN_POLICY_COMPLIANCE_MANIFEST_SHA256_TAG`].
    #[must_use]
    pub const fn inspected_control_manifest_digest(&self) -> Sha256Digest {
        self.inspected_control_manifest_digest
    }

    /// Exact sorted set of control identifiers inspected and bound by this admission token.
    #[must_use]
    pub const fn inspected_control_ids(&self) -> &BTreeSet<String> {
        &self.inspected_control_ids
    }

    /// Returns `true` if `control_id` was present in the inspected pack manifest bound by this
    /// admission token.
    #[must_use]
    pub fn contains_control(&self, control_id: &str) -> bool {
        self.inspected_control_ids.contains(control_id)
    }

    /// Verify that a materialized slice of [`PackControlContent`] matches the canonical control
    /// manifest (IDs, non-whitespace prose presence, and exact bytes of any non-whitespace prose;
    /// whitespace-only prose normalizes to absent) bound by this admission token.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`], [`PolicyError::InvalidIdentifier`], or
    /// [`PolicyError::BoundExceeded`] if `pack_controls` fails validation or does not match
    /// [`Self::inspected_control_manifest_digest`].
    pub fn verify_materialized_controls(
        &self,
        pack_controls: &[PackControlContent<'_>],
    ) -> Result<(), PolicyError> {
        let (digest, _, _) = compute_pack_control_manifest(
            self.spec.pack_id,
            self.spec.framework_version,
            pack_controls,
        )?;
        if digest != self.inspected_control_manifest_digest {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "materialized controls for pack `{}` do not match admitted control manifest digest",
                self.spec.pack_id
            )));
        }
        Ok(())
    }

    /// Verify that the inspected control set bound by this admission token matches
    /// `expected_control_ids` exactly.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if `expected_control_ids` is empty or
    /// differs from [`Self::inspected_control_ids`].
    pub fn verify_expected_control_manifest(
        &self,
        expected_control_ids: &BTreeSet<String>,
    ) -> Result<(), PolicyError> {
        if expected_control_ids.is_empty() || expected_control_ids != &self.inspected_control_ids {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "admitted control manifest for pack `{}` does not match expected control set",
                self.spec.pack_id
            )));
        }
        Ok(())
    }

    /// Verify that this admission token is authorized for `tenant_id`.
    ///
    /// Tenant-scoped rights records (mandatory for [`DistributionMode::CustomerSuppliedAdapter`]
    /// packs) must match `tenant_id` exactly; shared built-in rights records (`tenant_id == None`)
    /// are authorized for any valid non-nil tenant.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `tenant_id` is nil,
    /// [`PolicyError::ComplianceAdmissionDenied`] if a customer-supplied pack lacks tenant
    /// scoping, or [`PolicyError::CrossTenantViolation`] if the token is bound to a different
    /// tenant.
    pub fn verify_tenant(&self, tenant_id: &TenantId) -> Result<(), PolicyError> {
        if tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: tenant_id.as_str().to_owned(),
            });
        }
        if self.spec.distribution_mode == DistributionMode::CustomerSuppliedAdapter
            && self.tenant_id.is_none()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "customer-supplied compliance pack `{}` requires a tenant-scoped admission token",
                self.spec.pack_id
            )));
        }
        if let Some(bound) = &self.tenant_id
            && bound != tenant_id
        {
            return Err(PolicyError::CrossTenantViolation);
        }
        Ok(())
    }

    /// Verify that this admission token remains active (admitted, not draft-blocked, bounded
    /// lifetime `<= MAX_RIGHTS_TOKEN_LIFETIME_SECS`, not before `issued_at_epoch_seconds`, and
    /// not expired) at `now_epoch_seconds`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the catalog status is not
    /// [`PackStatus::Admitted`], the distribution mode is
    /// [`DistributionMode::DraftBlockedPendingRightsReview`], the token lacks a finite expiration
    /// timestamp, `issued_at_epoch_seconds == 0`, `expires_at <= issued_at`, lifetime exceeds
    /// [`MAX_RIGHTS_TOKEN_LIFETIME_SECS`], `now_epoch_seconds < issued_at`, or
    /// `now_epoch_seconds >= exp`.
    pub(crate) fn verify_active_at(&self, now_epoch_seconds: u64) -> Result<(), PolicyError> {
        if !is_spec_admissible(self.spec) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance pack `{}` is not admitted",
                self.spec.pack_id
            )));
        }
        if self.issued_at_epoch_seconds == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "rights record `{}` for pack `{}` must declare issued_at_epoch_seconds >= 1",
                self.rights_record_id, self.spec.pack_id
            )));
        }
        let Some(exp) = self.expires_at_epoch_seconds else {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance pack `{}` requires a finite expiration timestamp",
                self.spec.pack_id
            )));
        };
        if exp <= self.issued_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "rights record `{}` for pack `{}` has expiration {exp} not after issuance {}",
                self.rights_record_id, self.spec.pack_id, self.issued_at_epoch_seconds
            )));
        }
        if exp - self.issued_at_epoch_seconds > MAX_RIGHTS_TOKEN_LIFETIME_SECS {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "rights record `{}` for pack `{}` exceeds maximum bounded lifetime of {} seconds",
                self.rights_record_id, self.spec.pack_id, MAX_RIGHTS_TOKEN_LIFETIME_SECS
            )));
        }
        if now_epoch_seconds < self.issued_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "rights record `{}` for pack `{}` is not active before epoch {}",
                self.rights_record_id, self.spec.pack_id, self.issued_at_epoch_seconds
            )));
        }
        if now_epoch_seconds >= exp {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "rights record `{}` for pack `{}` expired at epoch {exp}",
                self.rights_record_id, self.spec.pack_id
            )));
        }
        Ok(())
    }

    /// Verify that this admission token is both active at `now_epoch_seconds` (admitted, not
    /// draft-blocked, bounded lifetime `<= MAX_RIGHTS_TOKEN_LIFETIME_SECS`, within
    /// `[issued_at_epoch_seconds, expires_at_epoch_seconds)`) and not withdrawn according to an
    /// authoritative [`DistributionRightsRevocationChecker`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the admission token is draft-blocked,
    /// has an invalid or excessive lifetime, is not yet active or expired at `now_epoch_seconds`,
    /// or fails [`DistributionRightsRevocationChecker::verify_not_revoked`].
    pub fn verify_active_with_revocation(
        &self,
        now_epoch_seconds: u64,
        revocation_checker: &dyn DistributionRightsRevocationChecker,
    ) -> Result<(), PolicyError> {
        self.verify_active_at(now_epoch_seconds)?;
        revocation_checker.verify_not_revoked(
            &self.rights_record_id,
            self.spec.pack_id,
            self.tenant_id.as_ref(),
            &self.reviewed_by,
            now_epoch_seconds,
        )
    }
}

/// Admit a compliance pack against the catalog, its cryptographically verified
/// [`DistributionRightsRecord`], and direct inspection of `pack_controls` under the ID-only
/// third-party prose guard, returning a sealed [`AdmittedCompliancePack`] token bound to the
/// inspected control manifest and required by the Evidence `0.2` and OSCAL `1.2.3` exporters.
///
/// # Errors
///
/// Fails closed with [`PolicyError::ComplianceAdmissionDenied`], [`PolicyError::InvalidIdentifier`],
/// or [`PolicyError::BoundExceeded`] if:
/// - `pack_id` is unknown,
/// - the pack status is [`PackStatus::DraftBlocked`] or its distribution mode is
///   [`DistributionMode::DraftBlockedPendingRightsReview`],
/// - `rights_record` is missing, malformed, targets a different pack, `framework_version`, or
///   `distribution_mode`, lacks signature bytes, fails cryptographic verification through
///   `rights_verifier`, or is expired at `now_epoch_seconds`,
/// - `pack_controls` is empty, exceeds [`MAX_PACK_CONTROLS`], contains duplicate or invalid
///   `control_id` entries, or
/// - any entry in `pack_controls` carries non-whitespace `verbatim_third_party_prose` while the
///   pack mode or rights record forbids prose redistribution (ID-only guard).
pub(crate) fn admit_compliance_pack(
    pack_id: &str,
    rights_record: Option<&DistributionRightsRecord>,
    rights_verifier: &dyn DistributionRightsVerifier,
    now_epoch_seconds: u64,
    pack_controls: &[PackControlContent<'_>],
) -> Result<AdmittedCompliancePack, PolicyError> {
    let Some(spec) = lookup_compliance_pack(pack_id) else {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "unknown compliance pack `{pack_id}`"
        )));
    };
    if !is_spec_admissible(spec) {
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
    if let Some(tid) = &rights.tenant_id
        && tid.is_nil()
    {
        return Err(PolicyError::InvalidIdentifier {
            field: "rights_record.tenant_id",
            value: tid.as_str().to_owned(),
        });
    }
    if spec.distribution_mode == DistributionMode::CustomerSuppliedAdapter
        && rights.tenant_id.is_none()
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "customer-supplied compliance pack `{pack_id}` requires a tenant-scoped rights record"
        )));
    }
    if rights.pack_id != pack_id {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` applies to `{}`, not `{pack_id}`",
            rights.record_id, rights.pack_id
        )));
    }
    if rights.framework_version != spec.framework_version {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` binds framework_version `{}`, expected `{}` for `{pack_id}`",
            rights.record_id, rights.framework_version, spec.framework_version
        )));
    }
    if rights.distribution_mode != spec.distribution_mode {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` binds distribution_mode `{}`, expected `{}` for `{pack_id}`",
            rights.record_id,
            rights.distribution_mode.as_str(),
            spec.distribution_mode.as_str()
        )));
    }
    if rights.license_basis.trim().is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` is missing license_basis",
            rights.record_id
        )));
    }
    if rights.signature_bytes.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` is missing cryptographic signature bytes",
            rights.record_id
        )));
    }
    if rights.issued_at_epoch_seconds == 0 {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` must declare issued_at_epoch_seconds >= 1",
            rights.record_id
        )));
    }
    let Some(exp) = rights.expires_at_epoch_seconds else {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{pack_id}` requires an expiring rights record"
        )));
    };
    if exp <= rights.issued_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` expiration {exp} must exceed issued_at_epoch_seconds {}",
            rights.record_id, rights.issued_at_epoch_seconds
        )));
    }
    if exp - rights.issued_at_epoch_seconds > MAX_RIGHTS_TOKEN_LIFETIME_SECS {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` exceeds maximum bounded lifetime of {} seconds",
            rights.record_id, MAX_RIGHTS_TOKEN_LIFETIME_SECS
        )));
    }
    if now_epoch_seconds < rights.issued_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` is not active before epoch {}",
            rights.record_id, rights.issued_at_epoch_seconds
        )));
    }
    if now_epoch_seconds >= exp {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` expired at epoch {exp}",
            rights.record_id
        )));
    }

    let payload_digest = rights.canonical_payload_digest()?;
    rights_verifier.verify_rights_signature(rights, &payload_digest)?;

    let (inspected_control_manifest_digest, inspected_control_ids, contains_third_party_prose) =
        compute_pack_control_manifest(pack_id, spec.framework_version, pack_controls)?;
    if rights.control_manifest_digest != inspected_control_manifest_digest {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "rights record `{}` control_manifest_digest does not match inspected controls for `{pack_id}`",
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

    Ok(AdmittedCompliancePack {
        spec,
        rights_record_id: rights.record_id.clone(),
        tenant_id: rights.tenant_id.clone(),
        reviewed_by: rights.reviewed_by.clone(),
        issued_at_epoch_seconds: rights.issued_at_epoch_seconds,
        expires_at_epoch_seconds: rights.expires_at_epoch_seconds,
        third_party_prose_redistributable: rights.third_party_prose_redistributable,
        inspected_control_manifest_digest,
        inspected_control_ids,
    })
}

/// Admit a compliance pack against the catalog, its cryptographically verified
/// [`DistributionRightsRecord`], direct inspection of `pack_controls` under the ID-only
/// third-party prose guard, and an authoritative [`DistributionRightsRevocationChecker`],
/// returning a sealed [`AdmittedCompliancePack`] token bound to the inspected control manifest.
///
/// # Errors
///
/// Fails closed with [`PolicyError::ComplianceAdmissionDenied`], [`PolicyError::InvalidIdentifier`],
/// or [`PolicyError::BoundExceeded`] if the pack is unknown or draft-blocked, the rights record
/// is missing, malformed, mismatched, expired, over-TTL, fails cryptographic signature
/// verification, fails control-manifest binding or ID-only prose inspection, or if either the
/// rights record or its reviewer is withdrawn according to `revocation_checker`.
pub fn admit_compliance_pack_with_revocation(
    pack_id: &str,
    rights_record: Option<&DistributionRightsRecord>,
    rights_verifier: &dyn DistributionRightsVerifier,
    revocation_checker: &dyn DistributionRightsRevocationChecker,
    now_epoch_seconds: u64,
    pack_controls: &[PackControlContent<'_>],
) -> Result<AdmittedCompliancePack, PolicyError> {
    let admitted = admit_compliance_pack(
        pack_id,
        rights_record,
        rights_verifier,
        now_epoch_seconds,
        pack_controls,
    )?;
    admitted.verify_active_with_revocation(now_epoch_seconds, revocation_checker)?;
    Ok(admitted)
}

/// Maximum number of compliance checks admitted in a single bounded OSCAL `1.2.3` export bundle.
///
/// In addition to this per-bundle check count cap, [`export_oscal_1_2_assessment_results`]
/// enforces aggregate MCJ-1 canonicalization budgets ([`MCJ1_MAX_NODES`] JSON nodes and
/// [`MCJ1_MAX_STRING_BYTES`] cumulative UTF-8 string bytes) up front via
/// [`PolicyError::BoundExceeded`], because worst-case maximum-length identifiers can exceed the
/// aggregate MCJ-1 byte budget below `MAX_OSCAL_EXPORT_CHECKS`. Larger assessments should be
/// partitioned by scope or collection window into multiple export bundles.
pub const MAX_OSCAL_EXPORT_CHECKS: usize = 512;

/// Maximum number of control mappings admitted on a single [`ComplianceCheckInput`] during
/// Evidence `0.2` projection or OSCAL `1.2.3` export.
pub const MAX_MAPPINGS_PER_CHECK: usize = 32;

/// Permitted neutral wording template for compliance statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PermittedClaimTemplate {
    /// Technical configuration posture observation mapped to control identifiers.
    TechnicalControlAlignment,
    /// Cryptographically verifiable evidence export supporting customer audits.
    AuditEvidenceSupport,
}

/// Controlled, zero-free-text scope qualifier vocabulary for compliance claim statements rendered
/// by [`render_controlled_claim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ControlledClaimScope {
    /// Fleet-wide technical posture scope.
    FleetWide,
    /// Managed workstation fleet.
    ManagedWorkstations,
    /// Managed server fleet.
    ManagedServers,
    /// Clinical or regulated healthcare endpoints.
    ClinicalEndpoints,
    /// Production tenant scope.
    ProductionTenant,
}

impl ControlledClaimScope {
    /// Canonical vetted scope label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FleetWide => "fleet-wide technical posture",
            Self::ManagedWorkstations => "managed workstation fleet",
            Self::ManagedServers => "managed server fleet",
            Self::ClinicalEndpoints => "clinical endpoint fleet",
            Self::ProductionTenant => "production tenant scope",
        }
    }
}

/// Render a vetted, regulator-safe compliance statement using a controlled scope vocabulary
/// backed by an active, tenant-bound [`AdmittedCompliancePack`] token (zero free-text surface).
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] if `tenant_id` is nil,
/// [`PolicyError::CrossTenantViolation`] if `admitted_pack` is bound to a different tenant, or
/// [`PolicyError::ComplianceAdmissionDenied`] if `admitted_pack` is draft-blocked, unscoped for a
/// customer-supplied pack, not yet active, expired, or revoked according to `revocation_checker`
/// at `now_epoch_seconds`, or if `claims_software_certification` is `true` for a pack that
/// forbids software certification claims.
pub fn render_controlled_claim(
    admitted_pack: &AdmittedCompliancePack,
    tenant_id: &TenantId,
    template: PermittedClaimTemplate,
    claims_software_certification: bool,
    scope: Option<ControlledClaimScope>,
    now_epoch_seconds: u64,
    revocation_checker: &dyn DistributionRightsRevocationChecker,
) -> Result<String, PolicyError> {
    admitted_pack.verify_active_with_revocation(now_epoch_seconds, revocation_checker)?;
    admitted_pack.verify_tenant(tenant_id)?;
    let spec = admitted_pack.spec();
    if claims_software_certification && spec.forbids_software_certification_claim {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "software certification claim is forbidden for `{}` (`{}`)",
            spec.framework, spec.pack_id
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
    Ok(match scope {
        Some(selected) => format!("{base} Scope: {}.", selected.as_str()),
        None => base,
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
///
/// Bound explicitly to `tenant_id`, `subject_id` (dataset or record subject identifier), and an
/// authorized `issued_by` principal inside a cryptographically attested [`LegalHoldSnapshot`] so
/// holds cannot be omitted, forged, or replayed across tenants or subjects during
/// [`arbitrate_retention_and_erasure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHold {
    /// Canonical legal hold identifier.
    pub hold_id: String,
    /// Owning tenant identifier to which this hold applies.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier to which this hold applies.
    pub subject_id: String,
    /// Issuing governance principal.
    pub issued_by: PrincipalId,
    /// Whether this hold is currently active.
    pub active: bool,
}

/// Maximum number of legal holds admitted in a single [`LegalHoldSnapshot`].
pub const MAX_LEGAL_HOLDS_PER_SNAPSHOT: usize = 256;

/// Maximum permitted validity window (24 hours in seconds) for a signed [`LegalHoldSnapshot`].
///
/// Snapshot lifetime is only a coarse upper bound on signature validity; destructive erasure
/// additionally requires both a tighter attestation recency window
/// ([`MAX_ERASURE_LEGAL_HOLD_AGE_SECS`]) and live authoritative currentness verification through
/// [`LegalHoldCurrentnessAuthority`] and [`ErasureExecutionFence`].
pub const MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS: u64 = 86_400;

/// Maximum permitted age (15 minutes in seconds) between a [`LegalHoldSnapshot`]'s
/// `attested_at_epoch_seconds` and `now_epoch_seconds` when authorizing destructive erasure.
pub const MAX_ERASURE_LEGAL_HOLD_AGE_SECS: u64 = 900;

/// Maximum number of retention obligations admitted in a single [`RetentionProvenanceSnapshot`].
pub const MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT: usize = 128;

/// Maximum permitted validity window (24 hours in seconds) for a signed
/// [`RetentionProvenanceSnapshot`].
pub const MAX_RETENTION_PROVENANCE_LIFETIME_SECS: u64 = 86_400;

/// Signed complete-set snapshot of all legal holds governing `(tenant_id, subject_id)`.
///
/// Callers cannot pass an unauthenticated `&[LegalHold]` slice (or omit active holds by passing
/// an empty slice) directly into [`arbitrate_retention_and_erasure`]. An authoritative legal-hold
/// governance service must attest the complete hold set (which may be empty only when no holds
/// apply) under a monotonic `generation` (`>= 1`) and a bounded validity window
/// `[attested_at_epoch_seconds, expires_at_epoch_seconds)`, verify it via
/// [`verify_legal_hold_snapshot`] to obtain a sealed [`VerifiedLegalHoldSnapshot`], and cross-check
/// it against [`LegalHoldCurrentnessAuthority`] during arbitration and pre-erasure execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldSnapshot {
    /// Canonical snapshot identifier.
    pub snapshot_id: String,
    /// Owning tenant identifier to which this snapshot applies.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier to which this snapshot applies.
    pub subject_id: String,
    /// Monotonic legal-hold snapshot generation (`>= 1`) bound into authoritative currentness
    /// checks so older unexpired snapshots cannot be replayed after a newer hold is committed.
    pub generation: u64,
    /// Authoritative governance principal attesting the completeness of `holds`.
    pub attested_by: PrincipalId,
    /// Unix epoch timestamp (seconds, `>= 1`) when this snapshot was attested.
    pub attested_at_epoch_seconds: u64,
    /// Strict expiration timestamp (Unix epoch seconds) of this snapshot.
    pub expires_at_epoch_seconds: u64,
    /// Complete set of legal holds governing `(tenant_id, subject_id)` as of
    /// `attested_at_epoch_seconds` (empty if and only if no holds exist).
    pub holds: Vec<LegalHold>,
    /// Cryptographic signature bytes authenticated by a [`LegalHoldSnapshotVerifier`].
    pub signature_bytes: Vec<u8>,
}

impl LegalHoldSnapshot {
    /// Validate snapshot structural invariants and compute its deterministic domain-separated
    /// SHA-256 signing digest under [`DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG`].
    ///
    /// Holds are canonically ordered by `hold_id` before hashing so equivalent complete hold sets
    /// produce identical digests while duplicate `hold_id` entries, zero generations, cross-tenant
    /// holds, or mismatched-subject holds fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::CrossTenantViolation`],
    /// [`PolicyError::ComplianceAdmissionDenied`], [`PolicyError::BoundExceeded`],
    /// [`PolicyError::Mcj1`], or [`PolicyError::Digest`] on any invalid field, zero generation,
    /// duplicate hold, mismatched tenant/subject, or bound violation.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        let sorted_holds = self.validate_and_sort_holds()?;
        let mut holds_json = Vec::with_capacity(sorted_holds.len());
        for hold in sorted_holds {
            let mut hold_obj = BTreeMap::new();
            hold_obj.insert(
                "hold_id".to_owned(),
                JsonValue::String(hold.hold_id.clone()),
            );
            hold_obj.insert(
                "tenant_id".to_owned(),
                JsonValue::String(hold.tenant_id.as_str().to_owned()),
            );
            hold_obj.insert(
                "subject_id".to_owned(),
                JsonValue::String(hold.subject_id.clone()),
            );
            hold_obj.insert(
                "issued_by".to_owned(),
                JsonValue::String(hold.issued_by.as_str().to_owned()),
            );
            hold_obj.insert("active".to_owned(), JsonValue::Bool(hold.active));
            holds_json.push(JsonValue::Object(hold_obj));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "snapshot_id".to_owned(),
            JsonValue::String(self.snapshot_id.clone()),
        );
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "subject_id".to_owned(),
            JsonValue::String(self.subject_id.clone()),
        );
        root.insert(
            "generation".to_owned(),
            JsonValue::String(self.generation.to_string()),
        );
        root.insert(
            "attested_by".to_owned(),
            JsonValue::String(self.attested_by.as_str().to_owned()),
        );
        root.insert(
            "attested_at_epoch_seconds".to_owned(),
            JsonValue::String(self.attested_at_epoch_seconds.to_string()),
        );
        root.insert(
            "expires_at_epoch_seconds".to_owned(),
            JsonValue::String(self.expires_at_epoch_seconds.to_string()),
        );
        root.insert("holds".to_owned(), JsonValue::Array(holds_json));

        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_LEGAL_HOLD_SNAPSHOT_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }

    fn validate_and_sort_holds(&self) -> Result<Vec<&LegalHold>, PolicyError> {
        if !is_canonical_identifier(&self.snapshot_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "snapshot_id",
                value: self.snapshot_id.clone(),
            });
        }
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.subject_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "subject_id",
                value: self.subject_id.clone(),
            });
        }
        if self.generation == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` must declare generation >= 1",
                self.snapshot_id
            )));
        }
        if self.holds.len() > MAX_LEGAL_HOLDS_PER_SNAPSHOT {
            return Err(PolicyError::BoundExceeded {
                collection: "legal_holds",
                max: MAX_LEGAL_HOLDS_PER_SNAPSHOT,
                found: self.holds.len(),
            });
        }
        let mut by_id: BTreeMap<&str, &LegalHold> = BTreeMap::new();
        for hold in &self.holds {
            if !is_canonical_identifier(&hold.hold_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "hold_id",
                    value: hold.hold_id.clone(),
                });
            }
            if hold.tenant_id.is_nil() {
                return Err(PolicyError::InvalidIdentifier {
                    field: "hold.tenant_id",
                    value: hold.tenant_id.as_str().to_owned(),
                });
            }
            if hold.tenant_id != self.tenant_id {
                return Err(PolicyError::CrossTenantViolation);
            }
            if !is_canonical_identifier(&hold.subject_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "hold.subject_id",
                    value: hold.subject_id.clone(),
                });
            }
            if hold.subject_id != self.subject_id {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "legal hold `{}` subject `{}` does not match snapshot subject `{}`",
                    hold.hold_id, hold.subject_id, self.subject_id
                )));
            }
            if by_id.insert(hold.hold_id.as_str(), hold).is_some() {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "duplicate legal hold `{}` in snapshot `{}`",
                    hold.hold_id, self.snapshot_id
                )));
            }
        }
        Ok(by_id.into_values().collect())
    }
}

/// Cryptographic verifier authenticating signed complete-set [`LegalHoldSnapshot`] artifacts.
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT accept any arbitrary key in a global trusted-key pool.
/// Implementations MUST:
/// 1. Recompute `snapshot.canonical_payload_digest()` internally and fail closed if it differs
///    from `payload_digest`.
/// 2. Authenticate `snapshot.signature_bytes` cryptographically over the canonical subject bound
///    to `payload_digest` against the trusted public key(s) authorized for `snapshot.attested_by`.
/// 3. Verify that `snapshot.attested_by` is explicitly authorized to attest complete legal-hold
///    snapshots for `(snapshot.tenant_id, snapshot.subject_id)`.
/// 4. Reject signatures minted for another role/domain, tenant, subject, or attester.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait LegalHoldSnapshotVerifier {
    /// Verify `snapshot.signature_bytes` over `payload_digest` on behalf of `snapshot.attested_by`
    /// and enforce tenant/subject attester authorization.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if `snapshot.attested_by` is
    /// unauthorized for `(snapshot.tenant_id, snapshot.subject_id)` or the cryptographic
    /// signature fails verification.
    fn verify_legal_hold_snapshot(
        &self,
        snapshot: &LegalHoldSnapshot,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Sealed cryptographic token proving a complete [`LegalHoldSnapshot`] was authenticated by a
/// [`LegalHoldSnapshotVerifier`] for `(tenant_id, subject_id)` within a bounded validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLegalHoldSnapshot {
    snapshot_id: String,
    tenant_id: TenantId,
    subject_id: String,
    generation: u64,
    attested_by: PrincipalId,
    attested_at_epoch_seconds: u64,
    expires_at_epoch_seconds: u64,
    holds: Vec<LegalHold>,
    payload_digest: Sha256Digest,
}

impl VerifiedLegalHoldSnapshot {
    /// Canonical snapshot identifier.
    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    /// Owning tenant identifier bound to this snapshot.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical dataset or subject identifier bound to this snapshot.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Monotonic generation number authenticated for this snapshot (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Authoritative governance principal that attested this snapshot.
    #[must_use]
    pub const fn attested_by(&self) -> &PrincipalId {
        &self.attested_by
    }

    /// Unix epoch timestamp (seconds) when this snapshot was attested.
    #[must_use]
    pub const fn attested_at_epoch_seconds(&self) -> u64 {
        self.attested_at_epoch_seconds
    }

    /// Strict expiration timestamp (Unix epoch seconds) of this snapshot.
    #[must_use]
    pub const fn expires_at_epoch_seconds(&self) -> u64 {
        self.expires_at_epoch_seconds
    }

    /// Complete, canonically `hold_id`-sorted legal-hold list attested by this snapshot.
    #[must_use]
    pub fn holds(&self) -> &[LegalHold] {
        &self.holds
    }

    /// Domain-separated SHA-256 digest authenticated for this snapshot.
    #[must_use]
    pub const fn payload_digest(&self) -> Sha256Digest {
        self.payload_digest
    }

    /// Verify that this legal-hold snapshot remains within its bounded validity window at
    /// `now_epoch_seconds`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the snapshot has an invalid or
    /// over-TTL validity window, is not yet active (`now_epoch_seconds < attested_at_epoch_seconds`),
    /// or has expired (`now_epoch_seconds >= expires_at_epoch_seconds`).
    pub fn verify_active_at(&self, now_epoch_seconds: u64) -> Result<(), PolicyError> {
        if self.generation == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` must declare generation >= 1",
                self.snapshot_id
            )));
        }
        if self.attested_at_epoch_seconds == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` must declare attested_at_epoch_seconds >= 1",
                self.snapshot_id
            )));
        }
        if self.expires_at_epoch_seconds <= self.attested_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` expiration {} must exceed attested_at_epoch_seconds {}",
                self.snapshot_id, self.expires_at_epoch_seconds, self.attested_at_epoch_seconds
            )));
        }
        if self.expires_at_epoch_seconds - self.attested_at_epoch_seconds
            > MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` exceeds maximum bounded lifetime of {} seconds",
                self.snapshot_id, MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS
            )));
        }
        if now_epoch_seconds < self.attested_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` is not active before epoch {}",
                self.snapshot_id, self.attested_at_epoch_seconds
            )));
        }
        if now_epoch_seconds >= self.expires_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` expired at epoch {}",
                self.snapshot_id, self.expires_at_epoch_seconds
            )));
        }
        Ok(())
    }
}

/// Verify a signed complete-set [`LegalHoldSnapshot`] against `verifier` at `now_epoch_seconds`
/// and return a sealed [`VerifiedLegalHoldSnapshot`] token required by
/// [`arbitrate_retention_and_erasure`].
///
/// # Errors
///
/// Fails closed with [`PolicyError::InvalidIdentifier`], [`PolicyError::CrossTenantViolation`],
/// [`PolicyError::BoundExceeded`], [`PolicyError::ComplianceAdmissionDenied`],
/// [`PolicyError::Mcj1`], or [`PolicyError::Digest`] if any identifier is invalid, `generation == 0`,
/// any hold belongs to another tenant/subject or duplicates a `hold_id`, `signature_bytes` is
/// empty, the validity window is invalid/over-TTL/not-yet-active/expired at `now_epoch_seconds`,
/// or `verifier` rejects the signature.
pub fn verify_legal_hold_snapshot(
    snapshot: &LegalHoldSnapshot,
    verifier: &dyn LegalHoldSnapshotVerifier,
    now_epoch_seconds: u64,
) -> Result<VerifiedLegalHoldSnapshot, PolicyError> {
    if snapshot.signature_bytes.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` is missing cryptographic signature bytes",
            snapshot.snapshot_id
        )));
    }
    if snapshot.attested_at_epoch_seconds == 0 {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` must declare attested_at_epoch_seconds >= 1",
            snapshot.snapshot_id
        )));
    }
    if snapshot.expires_at_epoch_seconds <= snapshot.attested_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` expiration {} must exceed attested_at_epoch_seconds {}",
            snapshot.snapshot_id,
            snapshot.expires_at_epoch_seconds,
            snapshot.attested_at_epoch_seconds
        )));
    }
    if snapshot.expires_at_epoch_seconds - snapshot.attested_at_epoch_seconds
        > MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` exceeds maximum bounded lifetime of {} seconds",
            snapshot.snapshot_id, MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS
        )));
    }
    if now_epoch_seconds < snapshot.attested_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` is not active before epoch {}",
            snapshot.snapshot_id, snapshot.attested_at_epoch_seconds
        )));
    }
    if now_epoch_seconds >= snapshot.expires_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` expired at epoch {}",
            snapshot.snapshot_id, snapshot.expires_at_epoch_seconds
        )));
    }

    let sorted_holds: Vec<LegalHold> = snapshot
        .validate_and_sort_holds()?
        .into_iter()
        .cloned()
        .collect();
    let payload_digest = snapshot.canonical_payload_digest()?;
    verifier.verify_legal_hold_snapshot(snapshot, &payload_digest)?;

    Ok(VerifiedLegalHoldSnapshot {
        snapshot_id: snapshot.snapshot_id.clone(),
        tenant_id: snapshot.tenant_id.clone(),
        subject_id: snapshot.subject_id.clone(),
        generation: snapshot.generation,
        attested_by: snapshot.attested_by.clone(),
        attested_at_epoch_seconds: snapshot.attested_at_epoch_seconds,
        expires_at_epoch_seconds: snapshot.expires_at_epoch_seconds,
        holds: sorted_holds,
        payload_digest,
    })
}

/// Authoritative current legal-hold snapshot anchor for `(tenant_id, subject_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldCurrentnessAnchor {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier.
    pub subject_id: String,
    /// Current authoritative legal-hold snapshot identifier.
    pub snapshot_id: String,
    /// Current monotonic legal-hold snapshot generation (`>= 1`).
    pub generation: u64,
    /// Current authenticated snapshot payload digest.
    pub payload_digest: Sha256Digest,
}

/// Sealed pre-erasure execution fence minted exclusively by [`arbitrate_retention_and_erasure`]
/// when returning [`ErasureOutcome::PermittedErasure`].
///
/// Destructive storage executors MUST call [`Self::verify_before_erasure`] against BOTH the
/// authoritative [`LegalHoldCurrentnessAuthority`] and [`RetentionProvenanceCurrentnessAuthority`]
/// immediately before deleting data so any legal hold or retention-obligation update committed
/// between arbitration and erasure — or expiry of either governing authorization — aborts
/// fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureExecutionFence {
    tenant_id: TenantId,
    subject_id: String,
    snapshot_id: String,
    generation: u64,
    snapshot_payload_digest: Sha256Digest,
    legal_hold_expires_at_epoch_seconds: u64,
    legal_hold_freshness_deadline_epoch_seconds: u64,
    retention_snapshot_id: String,
    retention_generation: u64,
    retention_payload_digest: Sha256Digest,
    retention_expires_at_epoch_seconds: u64,
    arbitrated_at_epoch_seconds: u64,
    valid_until_epoch_seconds: u64,
}

impl ErasureExecutionFence {
    /// Owning tenant identifier bound to this erasure fence.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical dataset or subject identifier bound to this erasure fence.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Authoritative legal-hold snapshot identifier pinned by this fence.
    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    /// Authoritative legal-hold snapshot generation pinned by this fence.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Authoritative legal-hold snapshot payload digest pinned by this fence.
    #[must_use]
    pub const fn snapshot_payload_digest(&self) -> Sha256Digest {
        self.snapshot_payload_digest
    }

    /// Expiration timestamp (Unix epoch seconds) of the legal-hold snapshot pinned by this fence.
    #[must_use]
    pub const fn legal_hold_expires_at_epoch_seconds(&self) -> u64 {
        self.legal_hold_expires_at_epoch_seconds
    }

    /// Erasure freshness deadline (Unix epoch seconds) derived from the legal-hold snapshot
    /// attestation timestamp plus [`MAX_ERASURE_LEGAL_HOLD_AGE_SECS`].
    #[must_use]
    pub const fn legal_hold_freshness_deadline_epoch_seconds(&self) -> u64 {
        self.legal_hold_freshness_deadline_epoch_seconds
    }

    /// Authoritative retention provenance snapshot identifier pinned by this fence.
    #[must_use]
    pub fn retention_snapshot_id(&self) -> &str {
        &self.retention_snapshot_id
    }

    /// Authoritative retention provenance snapshot generation pinned by this fence.
    #[must_use]
    pub const fn retention_generation(&self) -> u64 {
        self.retention_generation
    }

    /// Authoritative retention provenance payload digest pinned by this fence.
    #[must_use]
    pub const fn retention_payload_digest(&self) -> Sha256Digest {
        self.retention_payload_digest
    }

    /// Expiration timestamp (Unix epoch seconds) of the retention provenance snapshot pinned by
    /// this fence.
    #[must_use]
    pub const fn retention_expires_at_epoch_seconds(&self) -> u64 {
        self.retention_expires_at_epoch_seconds
    }

    /// Unix epoch timestamp (seconds) when erasure arbitration minted this fence.
    #[must_use]
    pub const fn arbitrated_at_epoch_seconds(&self) -> u64 {
        self.arbitrated_at_epoch_seconds
    }

    /// Strict Unix epoch deadline (seconds) after which this fence refuses erasure
    /// (`min(legal_hold_expires, legal_hold_freshness_deadline, retention_expires)`).
    #[must_use]
    pub const fn valid_until_epoch_seconds(&self) -> u64 {
        self.valid_until_epoch_seconds
    }

    /// Re-verify this erasure execution fence against both `legal_hold_authority` and
    /// `retention_authority` immediately prior to destructive erasure at `now_epoch_seconds`.
    ///
    /// # Errors
    ///
    /// Fails closed with [`PolicyError::ComplianceAdmissionDenied`] or
    /// [`PolicyError::CrossTenantViolation`] if `now_epoch_seconds` precedes arbitration, reaches
    /// or exceeds `valid_until_epoch_seconds` (bounded by legal-hold expiry, legal-hold erasure
    /// freshness, and retention-provenance expiry), or if either live authority reports that its
    /// state has been superseded or is unavailable.
    pub fn verify_before_erasure(
        &self,
        legal_hold_authority: &dyn LegalHoldCurrentnessAuthority,
        retention_authority: &dyn RetentionProvenanceCurrentnessAuthority,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError> {
        if now_epoch_seconds < self.arbitrated_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` cannot execute before arbitration epoch {}",
                self.subject_id, self.arbitrated_at_epoch_seconds
            )));
        }
        if now_epoch_seconds >= self.valid_until_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` expired at epoch {} (legal_hold_expires={}, legal_hold_freshness_deadline={}, retention_expires={})",
                self.subject_id,
                self.valid_until_epoch_seconds,
                self.legal_hold_expires_at_epoch_seconds,
                self.legal_hold_freshness_deadline_epoch_seconds,
                self.retention_expires_at_epoch_seconds
            )));
        }
        legal_hold_authority.verify_erasure_fence(self, now_epoch_seconds)?;
        retention_authority.verify_erasure_fence_retention(self, now_epoch_seconds)
    }
}

/// Authoritative live legal-hold currentness service consulted during
/// [`arbitrate_retention_and_erasure`] and pre-erasure [`ErasureExecutionFence::verify_before_erasure`].
///
/// Prevents replay of an older still-unexpired signed [`VerifiedLegalHoldSnapshot`] after a newer
/// hold generation has been committed, and blocks destructive erasure fail-closed if the
/// legal-hold authority is unreachable or if a hold is inserted between arbitration and execution.
pub trait LegalHoldCurrentnessAuthority {
    /// Load the latest authoritative [`LegalHoldCurrentnessAnchor`] for `(tenant_id, subject_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if no authoritative anchor exists or the
    /// legal-hold service is unavailable.
    fn load_current_legal_hold_anchor(
        &self,
        tenant_id: &TenantId,
        subject_id: &str,
    ) -> Result<LegalHoldCurrentnessAnchor, PolicyError>;

    /// Verify that `fence` remains valid and unsuperseded at `now_epoch_seconds` immediately
    /// before destructive erasure executes.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] or
    /// [`PolicyError::CrossTenantViolation`] if `fence` is expired, mismatched, superseded by a
    /// newer legal-hold generation, or the authority is unavailable.
    fn verify_erasure_fence(
        &self,
        fence: &ErasureExecutionFence,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError>;
}

/// Reference in-memory [`LegalHoldCurrentnessAuthority`] enforcing strictly monotonic legal-hold
/// snapshot generations per `(tenant_id, subject_id)`.
///
/// Intentionally does not implement `Clone` so callers cannot snapshot and roll back authoritative
/// currentness state by cloning an older anchor table.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InMemoryLegalHoldAuthority {
    anchors: BTreeMap<(TenantId, String), LegalHoldCurrentnessAnchor>,
}

impl InMemoryLegalHoldAuthority {
    /// Create an empty fail-closed legal-hold currentness authority.
    #[must_use]
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Commit a cryptographically verified [`VerifiedLegalHoldSnapshot`] as the new authoritative
    /// current state for `(tenant_id, subject_id)`, enforcing strictly monotonic generations.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if `snapshot.generation() == 0` or does
    /// not strictly exceed the previously committed generation for `(tenant_id, subject_id)`.
    pub fn commit_verified_snapshot(
        &mut self,
        snapshot: &VerifiedLegalHoldSnapshot,
    ) -> Result<(), PolicyError> {
        if snapshot.generation() == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` must declare generation >= 1",
                snapshot.snapshot_id()
            )));
        }
        let key = (
            snapshot.tenant_id().clone(),
            snapshot.subject_id().to_owned(),
        );
        if let Some(existing) = self.anchors.get(&key)
            && snapshot.generation() <= existing.generation
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold snapshot `{}` generation {} does not strictly advance current generation {}",
                snapshot.snapshot_id(),
                snapshot.generation(),
                existing.generation
            )));
        }
        self.anchors.insert(
            key,
            LegalHoldCurrentnessAnchor {
                tenant_id: snapshot.tenant_id().clone(),
                subject_id: snapshot.subject_id().to_owned(),
                snapshot_id: snapshot.snapshot_id().to_owned(),
                generation: snapshot.generation(),
                payload_digest: snapshot.payload_digest(),
            },
        );
        Ok(())
    }
}

impl LegalHoldCurrentnessAuthority for InMemoryLegalHoldAuthority {
    fn load_current_legal_hold_anchor(
        &self,
        tenant_id: &TenantId,
        subject_id: &str,
    ) -> Result<LegalHoldCurrentnessAnchor, PolicyError> {
        self.anchors
            .get(&(tenant_id.clone(), subject_id.to_owned()))
            .cloned()
            .ok_or_else(|| {
                PolicyError::ComplianceAdmissionDenied(format!(
                    "no authoritative legal hold currentness anchor registered for subject `{subject_id}`"
                ))
            })
    }

    fn verify_erasure_fence(
        &self,
        fence: &ErasureExecutionFence,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError> {
        if now_epoch_seconds < fence.arbitrated_at_epoch_seconds()
            || now_epoch_seconds >= fence.valid_until_epoch_seconds()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` is outside its valid execution window (valid_until={}, legal_hold_expires={}, legal_hold_freshness_deadline={}, retention_expires={})",
                fence.subject_id(),
                fence.valid_until_epoch_seconds(),
                fence.legal_hold_expires_at_epoch_seconds(),
                fence.legal_hold_freshness_deadline_epoch_seconds(),
                fence.retention_expires_at_epoch_seconds()
            )));
        }
        let current = self.load_current_legal_hold_anchor(fence.tenant_id(), fence.subject_id())?;
        if current.tenant_id != *fence.tenant_id() {
            return Err(PolicyError::CrossTenantViolation);
        }
        if current.subject_id != fence.subject_id()
            || current.generation != fence.generation()
            || current.snapshot_id != fence.snapshot_id()
            || current.payload_digest != fence.snapshot_payload_digest()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` was superseded by legal hold snapshot `{}` generation {}",
                fence.subject_id(),
                current.snapshot_id,
                current.generation
            )));
        }
        Ok(())
    }
}

/// Signed authoritative snapshot of retention obligations and record creation provenance governing
/// `(tenant_id, subject_id)`.
///
/// Callers cannot pass unauthenticated `&[RetentionObligation]` slices or caller-supplied
/// `record_age_days` directly into [`arbitrate_retention_and_erasure`]; both must be verified
/// through [`verify_retention_provenance`] to obtain a sealed [`VerifiedRetentionProvenance`]
/// token, from which record age is conservatively derived as
/// `(now_epoch_seconds - record_created_at_epoch_seconds) / 86_400`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionProvenanceSnapshot {
    /// Canonical provenance snapshot identifier.
    pub snapshot_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier.
    pub subject_id: String,
    /// Monotonic retention provenance generation (`>= 1`) enforced by
    /// [`RetentionProvenanceCurrentnessAuthority`] so superseded retention obligations cannot be
    /// replayed within their signing TTL.
    pub generation: u64,
    /// Authoritative governance or storage principal attesting obligations and creation timestamp.
    pub attested_by: PrincipalId,
    /// Authoritative Unix epoch timestamp (seconds, `>= 1`) when the governed record was created.
    pub record_created_at_epoch_seconds: u64,
    /// Unix epoch timestamp (seconds, `>= 1`) when this provenance snapshot was attested.
    pub attested_at_epoch_seconds: u64,
    /// Strict expiration timestamp (Unix epoch seconds) of this provenance snapshot.
    pub expires_at_epoch_seconds: u64,
    /// Complete non-empty set of retention obligations governing `(tenant_id, subject_id)`.
    pub obligations: Vec<RetentionObligation>,
    /// Cryptographic signature bytes authenticated by a [`RetentionProvenanceVerifier`].
    pub signature_bytes: Vec<u8>,
}

impl RetentionProvenanceSnapshot {
    /// Validate provenance structural invariants and compute its deterministic domain-separated
    /// SHA-256 signing digest under [`DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG`].
    ///
    /// Obligations are canonically ordered by `obligation_id` before hashing while duplicate
    /// `obligation_id` entries, empty obligation sets, zero retention days, or invalid creation
    /// timestamps fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::ComplianceAdmissionDenied`],
    /// [`PolicyError::BoundExceeded`], [`PolicyError::Mcj1`], or [`PolicyError::Digest`] on any
    /// invalid field, duplicate obligation, empty obligation set, or bound violation.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        let sorted_obligations = self.validate_and_sort_obligations()?;
        let mut obligations_json = Vec::with_capacity(sorted_obligations.len());
        for ob in sorted_obligations {
            let mut ob_obj = BTreeMap::new();
            ob_obj.insert(
                "obligation_id".to_owned(),
                JsonValue::String(ob.obligation_id.clone()),
            );
            ob_obj.insert(
                "framework".to_owned(),
                JsonValue::String(ob.framework.clone()),
            );
            ob_obj.insert(
                "min_retention_days".to_owned(),
                JsonValue::String(ob.min_retention_days.to_string()),
            );
            ob_obj.insert(
                "audit_immutable".to_owned(),
                JsonValue::Bool(ob.audit_immutable),
            );
            obligations_json.push(JsonValue::Object(ob_obj));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "snapshot_id".to_owned(),
            JsonValue::String(self.snapshot_id.clone()),
        );
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "subject_id".to_owned(),
            JsonValue::String(self.subject_id.clone()),
        );
        root.insert(
            "generation".to_owned(),
            JsonValue::String(self.generation.to_string()),
        );
        root.insert(
            "attested_by".to_owned(),
            JsonValue::String(self.attested_by.as_str().to_owned()),
        );
        root.insert(
            "record_created_at_epoch_seconds".to_owned(),
            JsonValue::String(self.record_created_at_epoch_seconds.to_string()),
        );
        root.insert(
            "attested_at_epoch_seconds".to_owned(),
            JsonValue::String(self.attested_at_epoch_seconds.to_string()),
        );
        root.insert(
            "expires_at_epoch_seconds".to_owned(),
            JsonValue::String(self.expires_at_epoch_seconds.to_string()),
        );
        root.insert("obligations".to_owned(), JsonValue::Array(obligations_json));

        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_RETENTION_PROVENANCE_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }

    fn validate_and_sort_obligations(&self) -> Result<Vec<&RetentionObligation>, PolicyError> {
        if !is_canonical_identifier(&self.snapshot_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "snapshot_id",
                value: self.snapshot_id.clone(),
            });
        }
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.subject_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "subject_id",
                value: self.subject_id.clone(),
            });
        }
        if self.generation == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` must declare generation >= 1",
                self.snapshot_id
            )));
        }
        if self.record_created_at_epoch_seconds == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` must declare record_created_at_epoch_seconds >= 1",
                self.snapshot_id
            )));
        }
        if self.attested_at_epoch_seconds == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` must declare attested_at_epoch_seconds >= 1",
                self.snapshot_id
            )));
        }
        if self.record_created_at_epoch_seconds > self.attested_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` record_created_at_epoch_seconds {} exceeds attested_at_epoch_seconds {}",
                self.snapshot_id,
                self.record_created_at_epoch_seconds,
                self.attested_at_epoch_seconds
            )));
        }
        if self.obligations.is_empty() {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "at least one retention obligation must be supplied".to_owned(),
            ));
        }
        if self.obligations.len() > MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT {
            return Err(PolicyError::BoundExceeded {
                collection: "retention_obligations",
                max: MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT,
                found: self.obligations.len(),
            });
        }
        let mut by_id: BTreeMap<&str, &RetentionObligation> = BTreeMap::new();
        for ob in &self.obligations {
            if !is_canonical_identifier(&ob.obligation_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "obligation_id",
                    value: ob.obligation_id.clone(),
                });
            }
            if !is_evidence_token(&ob.framework) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "obligation.framework",
                    value: ob.framework.clone(),
                });
            }
            if ob.min_retention_days == 0 {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "retention obligation `{}` must declare min_retention_days >= 1",
                    ob.obligation_id
                )));
            }
            if by_id.insert(ob.obligation_id.as_str(), ob).is_some() {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "duplicate retention obligation `{}` in provenance snapshot `{}`",
                    ob.obligation_id, self.snapshot_id
                )));
            }
        }
        Ok(by_id.into_values().collect())
    }
}

/// Cryptographic verifier authenticating signed [`RetentionProvenanceSnapshot`] artifacts.
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT accept any arbitrary key in a global trusted-key pool.
/// Implementations MUST:
/// 1. Recompute `snapshot.canonical_payload_digest()` internally and fail closed if it differs
///    from `payload_digest`.
/// 2. Authenticate `snapshot.signature_bytes` cryptographically over the canonical subject bound
///    to `payload_digest` against the trusted public key(s) authorized for `snapshot.attested_by`.
/// 3. Verify that `snapshot.attested_by` is explicitly authorized to attest retention obligations
///    and record creation timestamps for `(snapshot.tenant_id, snapshot.subject_id)`.
/// 4. Reject signatures minted for another role/domain, tenant, subject, or attester.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait RetentionProvenanceVerifier {
    /// Verify `snapshot.signature_bytes` over `payload_digest` on behalf of `snapshot.attested_by`
    /// and enforce tenant/subject attester authorization.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if `snapshot.attested_by` is
    /// unauthorized for `(snapshot.tenant_id, snapshot.subject_id)` or the cryptographic
    /// signature fails verification.
    fn verify_retention_provenance(
        &self,
        snapshot: &RetentionProvenanceSnapshot,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Sealed cryptographic token proving a [`RetentionProvenanceSnapshot`] was authenticated by a
/// [`RetentionProvenanceVerifier`] for `(tenant_id, subject_id)` within a bounded validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRetentionProvenance {
    snapshot_id: String,
    tenant_id: TenantId,
    subject_id: String,
    generation: u64,
    attested_by: PrincipalId,
    record_created_at_epoch_seconds: u64,
    attested_at_epoch_seconds: u64,
    expires_at_epoch_seconds: u64,
    obligations: Vec<RetentionObligation>,
    payload_digest: Sha256Digest,
}

impl VerifiedRetentionProvenance {
    /// Canonical provenance snapshot identifier.
    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    /// Owning tenant identifier bound to this provenance snapshot.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Canonical dataset or subject identifier bound to this provenance snapshot.
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Monotonic retention provenance generation (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Authoritative principal that attested this provenance snapshot.
    #[must_use]
    pub const fn attested_by(&self) -> &PrincipalId {
        &self.attested_by
    }

    /// Authenticated Unix epoch creation timestamp (seconds) of the governed record.
    #[must_use]
    pub const fn record_created_at_epoch_seconds(&self) -> u64 {
        self.record_created_at_epoch_seconds
    }

    /// Unix epoch timestamp (seconds) when this provenance snapshot was attested.
    #[must_use]
    pub const fn attested_at_epoch_seconds(&self) -> u64 {
        self.attested_at_epoch_seconds
    }

    /// Strict expiration timestamp (Unix epoch seconds) of this provenance snapshot.
    #[must_use]
    pub const fn expires_at_epoch_seconds(&self) -> u64 {
        self.expires_at_epoch_seconds
    }

    /// Complete, canonically `obligation_id`-sorted retention obligations attested for this
    /// subject.
    #[must_use]
    pub fn obligations(&self) -> &[RetentionObligation] {
        &self.obligations
    }

    /// Domain-separated SHA-256 digest authenticated for this provenance snapshot.
    #[must_use]
    pub const fn payload_digest(&self) -> Sha256Digest {
        self.payload_digest
    }

    /// Verify that this retention provenance snapshot remains within its bounded validity window
    /// at `now_epoch_seconds`.
    ///
    /// Structural invariants (non-zero timestamps, `record_created_at <= attested_at`, and bounded
    /// lifetime `<= MAX_RETENTION_PROVENANCE_LIFETIME_SECS`) are enforced upon construction in
    /// [`verify_retention_provenance`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if the provenance snapshot is not yet
    /// active (`now_epoch_seconds < attested_at_epoch_seconds`) or has expired
    /// (`now_epoch_seconds >= expires_at_epoch_seconds`).
    pub fn verify_active_at(&self, now_epoch_seconds: u64) -> Result<(), PolicyError> {
        if now_epoch_seconds < self.attested_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` is not active before epoch {}",
                self.snapshot_id, self.attested_at_epoch_seconds
            )));
        }
        if now_epoch_seconds >= self.expires_at_epoch_seconds {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` expired at epoch {}",
                self.snapshot_id, self.expires_at_epoch_seconds
            )));
        }
        Ok(())
    }

    /// Conservatively derive the elapsed whole-day age of the governed record at
    /// `now_epoch_seconds` as `(now_epoch_seconds - record_created_at_epoch_seconds) / 86_400`.
    ///
    /// # Errors
    ///
    /// Fails closed with [`PolicyError::ComplianceAdmissionDenied`] if `now_epoch_seconds` is
    /// earlier than `record_created_at_epoch_seconds`.
    pub fn derived_record_age_days(&self, now_epoch_seconds: u64) -> Result<u32, PolicyError> {
        let Some(elapsed_secs) =
            now_epoch_seconds.checked_sub(self.record_created_at_epoch_seconds)
        else {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` record_created_at_epoch_seconds {} is later than arbitration epoch {now_epoch_seconds}",
                self.snapshot_id, self.record_created_at_epoch_seconds
            )));
        };
        Ok(u32::try_from(elapsed_secs / 86_400).unwrap_or(u32::MAX))
    }
}

/// Verify a signed [`RetentionProvenanceSnapshot`] against `verifier` at `now_epoch_seconds` and
/// return a sealed [`VerifiedRetentionProvenance`] token required by
/// [`arbitrate_retention_and_erasure`].
///
/// # Errors
///
/// Fails closed with [`PolicyError::InvalidIdentifier`], [`PolicyError::BoundExceeded`],
/// [`PolicyError::ComplianceAdmissionDenied`], [`PolicyError::Mcj1`], or [`PolicyError::Digest`]
/// if any identifier is invalid, `signature_bytes` is empty, `obligations` is empty/duplicate/
/// over-bound, creation or validity timestamps are invalid/over-TTL/inactive/expired, or
/// `verifier` rejects the signature.
pub fn verify_retention_provenance(
    snapshot: &RetentionProvenanceSnapshot,
    verifier: &dyn RetentionProvenanceVerifier,
    now_epoch_seconds: u64,
) -> Result<VerifiedRetentionProvenance, PolicyError> {
    if snapshot.signature_bytes.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` is missing cryptographic signature bytes",
            snapshot.snapshot_id
        )));
    }
    let sorted_obligations: Vec<RetentionObligation> = snapshot
        .validate_and_sort_obligations()?
        .into_iter()
        .cloned()
        .collect();
    if snapshot.expires_at_epoch_seconds <= snapshot.attested_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` expiration {} must exceed attested_at_epoch_seconds {}",
            snapshot.snapshot_id,
            snapshot.expires_at_epoch_seconds,
            snapshot.attested_at_epoch_seconds
        )));
    }
    if snapshot.expires_at_epoch_seconds - snapshot.attested_at_epoch_seconds
        > MAX_RETENTION_PROVENANCE_LIFETIME_SECS
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` exceeds maximum bounded lifetime of {} seconds",
            snapshot.snapshot_id, MAX_RETENTION_PROVENANCE_LIFETIME_SECS
        )));
    }
    if now_epoch_seconds < snapshot.attested_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` is not active before epoch {}",
            snapshot.snapshot_id, snapshot.attested_at_epoch_seconds
        )));
    }
    if now_epoch_seconds >= snapshot.expires_at_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` expired at epoch {}",
            snapshot.snapshot_id, snapshot.expires_at_epoch_seconds
        )));
    }

    let payload_digest = snapshot.canonical_payload_digest()?;
    verifier.verify_retention_provenance(snapshot, &payload_digest)?;

    Ok(VerifiedRetentionProvenance {
        snapshot_id: snapshot.snapshot_id.clone(),
        tenant_id: snapshot.tenant_id.clone(),
        subject_id: snapshot.subject_id.clone(),
        generation: snapshot.generation,
        attested_by: snapshot.attested_by.clone(),
        record_created_at_epoch_seconds: snapshot.record_created_at_epoch_seconds,
        attested_at_epoch_seconds: snapshot.attested_at_epoch_seconds,
        expires_at_epoch_seconds: snapshot.expires_at_epoch_seconds,
        obligations: sorted_obligations,
        payload_digest,
    })
}

/// Authoritative current retention-provenance snapshot anchor for `(tenant_id, subject_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionProvenanceCurrentnessAnchor {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier.
    pub subject_id: String,
    /// Current authoritative retention provenance snapshot identifier.
    pub snapshot_id: String,
    /// Current monotonic retention provenance generation (`>= 1`).
    pub generation: u64,
    /// Current authenticated retention provenance payload digest.
    pub payload_digest: Sha256Digest,
}

/// Authoritative live retention-provenance currentness service consulted during
/// [`arbitrate_retention_and_erasure`] and pre-erasure [`ErasureExecutionFence::verify_before_erasure`].
///
/// Prevents replay of an older still-unexpired signed [`VerifiedRetentionProvenance`] after a newer
/// retention provenance generation (such as an extended retention obligation or newly added
/// immutability lock) has been committed, and blocks destructive erasure fail-closed if the
/// authority is unreachable or retention provenance is updated between arbitration and execution.
pub trait RetentionProvenanceCurrentnessAuthority {
    /// Load the latest authoritative [`RetentionProvenanceCurrentnessAnchor`] for
    /// `(tenant_id, subject_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if no authoritative anchor exists or the
    /// retention currentness service is unavailable.
    fn load_current_retention_provenance_anchor(
        &self,
        tenant_id: &TenantId,
        subject_id: &str,
    ) -> Result<RetentionProvenanceCurrentnessAnchor, PolicyError>;

    /// Verify that `fence` remains valid and unsuperseded with respect to retention provenance at
    /// `now_epoch_seconds` immediately before destructive erasure executes.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] or
    /// [`PolicyError::CrossTenantViolation`] if `fence` is expired, mismatched, superseded by a
    /// newer retention provenance generation, or the authority is unavailable.
    fn verify_erasure_fence_retention(
        &self,
        fence: &ErasureExecutionFence,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError>;
}

/// Reference in-memory [`RetentionProvenanceCurrentnessAuthority`] enforcing strictly monotonic
/// retention provenance snapshot generations per `(tenant_id, subject_id)`.
///
/// Intentionally does not implement `Clone` so callers cannot snapshot and roll back authoritative
/// currentness state by cloning an older anchor table.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InMemoryRetentionProvenanceAuthority {
    anchors: BTreeMap<(TenantId, String), RetentionProvenanceCurrentnessAnchor>,
}

impl InMemoryRetentionProvenanceAuthority {
    /// Create an empty fail-closed retention-provenance currentness authority.
    #[must_use]
    pub fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Commit a cryptographically verified [`VerifiedRetentionProvenance`] as the new authoritative
    /// current state for `(tenant_id, subject_id)`, enforcing strictly monotonic generations.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::ComplianceAdmissionDenied`] if `snapshot.generation() == 0` or does
    /// not strictly exceed the previously committed generation for `(tenant_id, subject_id)`.
    pub fn commit_verified_snapshot(
        &mut self,
        snapshot: &VerifiedRetentionProvenance,
    ) -> Result<(), PolicyError> {
        if snapshot.generation() == 0 {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` must declare generation >= 1",
                snapshot.snapshot_id()
            )));
        }
        let key = (
            snapshot.tenant_id().clone(),
            snapshot.subject_id().to_owned(),
        );
        if let Some(existing) = self.anchors.get(&key)
            && snapshot.generation() <= existing.generation
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "retention provenance `{}` generation {} does not strictly advance current generation {}",
                snapshot.snapshot_id(),
                snapshot.generation(),
                existing.generation
            )));
        }
        self.anchors.insert(
            key,
            RetentionProvenanceCurrentnessAnchor {
                tenant_id: snapshot.tenant_id().clone(),
                subject_id: snapshot.subject_id().to_owned(),
                snapshot_id: snapshot.snapshot_id().to_owned(),
                generation: snapshot.generation(),
                payload_digest: snapshot.payload_digest(),
            },
        );
        Ok(())
    }
}

impl RetentionProvenanceCurrentnessAuthority for InMemoryRetentionProvenanceAuthority {
    fn load_current_retention_provenance_anchor(
        &self,
        tenant_id: &TenantId,
        subject_id: &str,
    ) -> Result<RetentionProvenanceCurrentnessAnchor, PolicyError> {
        self.anchors
            .get(&(tenant_id.clone(), subject_id.to_owned()))
            .cloned()
            .ok_or_else(|| {
                PolicyError::ComplianceAdmissionDenied(format!(
                    "no authoritative retention provenance currentness anchor registered for subject `{subject_id}`"
                ))
            })
    }

    fn verify_erasure_fence_retention(
        &self,
        fence: &ErasureExecutionFence,
        now_epoch_seconds: u64,
    ) -> Result<(), PolicyError> {
        if now_epoch_seconds < fence.arbitrated_at_epoch_seconds()
            || now_epoch_seconds >= fence.valid_until_epoch_seconds()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` is outside its valid execution window (valid_until={}, legal_hold_expires={}, legal_hold_freshness_deadline={}, retention_expires={})",
                fence.subject_id(),
                fence.valid_until_epoch_seconds(),
                fence.legal_hold_expires_at_epoch_seconds(),
                fence.legal_hold_freshness_deadline_epoch_seconds(),
                fence.retention_expires_at_epoch_seconds()
            )));
        }
        let current =
            self.load_current_retention_provenance_anchor(fence.tenant_id(), fence.subject_id())?;
        if current.tenant_id != *fence.tenant_id() {
            return Err(PolicyError::CrossTenantViolation);
        }
        if current.subject_id != fence.subject_id()
            || current.generation != fence.retention_generation()
            || current.snapshot_id != fence.retention_snapshot_id()
            || current.payload_digest != fence.retention_payload_digest()
        {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "erasure execution fence for `{}` was superseded by retention provenance `{}` generation {}",
                fence.subject_id(),
                current.snapshot_id,
                current.generation
            )));
        }
        Ok(())
    }
}

/// Target identity and authorized legal-hold issuers for [`arbitrate_retention_and_erasure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureArbitrationContext {
    /// Owning tenant identifier of the dataset/record being arbitrated.
    pub tenant_id: TenantId,
    /// Canonical dataset or subject identifier of the record being arbitrated.
    pub subject_id: String,
    /// Explicit allowlist of governance principals authorized to issue legal holds for this
    /// `(tenant_id, subject_id)`.
    ///
    /// Whenever the verified snapshot contains one or more holds, every hold's `issued_by`
    /// principal MUST be present in this allowlist; an empty allowlist therefore rejects any
    /// non-empty hold set fail-closed.
    pub authorized_hold_issuers: BTreeSet<PrincipalId>,
}

/// Outcome of GDPR erasure arbitration against authenticated retention obligations, record
/// creation provenance, and current legal holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErasureOutcome {
    /// Deletion and erasure blocked fail-closed by an active legal hold.
    BlockedByLegalHold {
        /// Active hold identifier blocking erasure.
        hold_id: String,
    },
    /// Retention period is still active or audit immutability applies; erase PII by
    /// pseudonymization only while preserving the immutable audit chain, and only after
    /// re-verifying `execution_fence` immediately before pseudonymization.
    ///
    /// Note that [`ErasureExecutionFence::verify_before_erasure`] enforces pre-execution authority
    /// freshness and expiration checks; durable storage adapters must additionally coordinate
    /// authority checks with storage mutation via transactional fencing or leases.
    PseudonymizeOnly {
        /// Effective longest retention period in days.
        effective_retention_days: u32,
        /// Winning obligation identifier driving the longest retention.
        governing_obligation_id: String,
        /// Deterministic lexicographically smallest immutable obligation identifier whenever at
        /// least one active obligation declares `audit_immutable == true`, distinguishing
        /// immutability provenance from longest-retention provenance.
        immutability_obligation_id: Option<String>,
        /// Sealed pre-execution fence that MUST be verified via
        /// [`ErasureExecutionFence::verify_before_erasure`] against
        /// [`LegalHoldCurrentnessAuthority`] and [`RetentionProvenanceCurrentnessAuthority`]
        /// immediately before executing pseudonymization.
        execution_fence: ErasureExecutionFence,
    },
    /// Retention period has elapsed with no legal hold and no immutability lock; full erasure
    /// allowed only after re-verifying `execution_fence` immediately before destructive storage
    /// execution.
    PermittedErasure {
        /// Effective longest retention period that elapsed.
        effective_retention_days: u32,
        /// Sealed pre-erasure execution fence that MUST be verified against
        /// [`LegalHoldCurrentnessAuthority`] immediately before destructive erasure.
        execution_fence: ErasureExecutionFence,
    },
}

/// Resolve effective retention by **longest-wins** and arbitrate a GDPR erasure request against
/// cryptographically verified [`VerifiedRetentionProvenance`], a verified complete
/// [`VerifiedLegalHoldSnapshot`], and live authoritative
/// [`RetentionProvenanceCurrentnessAuthority`] and [`LegalHoldCurrentnessAuthority`] services.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] on nil tenant IDs or non-canonical identifiers,
/// [`PolicyError::CrossTenantViolation`] if `retention_provenance`, `legal_hold_snapshot`, any
/// hold inside it, or either live currentness anchor belongs to a different tenant than
/// `context.tenant_id`, or [`PolicyError::ComplianceAdmissionDenied`] if either verified snapshot
/// is inactive, expired, targets a different subject, has empty/invalid obligations, if either
/// snapshot is superseded by a newer generation or differs from its live currentness authority, if
/// any [`LegalHold`] was issued by a principal absent from `context.authorized_hold_issuers`, or
/// if destructive erasure is attempted past any governing deadline (legal-hold expiry, legal-hold
/// [`MAX_ERASURE_LEGAL_HOLD_AGE_SECS`] freshness bound, or retention-provenance expiry).
pub fn arbitrate_retention_and_erasure(
    context: &ErasureArbitrationContext,
    retention_provenance: &VerifiedRetentionProvenance,
    retention_currentness_authority: &dyn RetentionProvenanceCurrentnessAuthority,
    legal_hold_snapshot: &VerifiedLegalHoldSnapshot,
    currentness_authority: &dyn LegalHoldCurrentnessAuthority,
    now_epoch_seconds: u64,
) -> Result<ErasureOutcome, PolicyError> {
    if context.tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: context.tenant_id.as_str().to_owned(),
        });
    }
    if !is_canonical_identifier(&context.subject_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "subject_id",
            value: context.subject_id.clone(),
        });
    }

    retention_provenance.verify_active_at(now_epoch_seconds)?;
    if retention_provenance.tenant_id() != &context.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if retention_provenance.subject_id() != context.subject_id {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` subject `{}` does not match target subject `{}`",
            retention_provenance.snapshot_id(),
            retention_provenance.subject_id(),
            context.subject_id
        )));
    }
    let current_retention_anchor = retention_currentness_authority
        .load_current_retention_provenance_anchor(&context.tenant_id, &context.subject_id)?;
    if current_retention_anchor.tenant_id != context.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if current_retention_anchor.subject_id != context.subject_id
        || current_retention_anchor.generation == 0
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance currentness anchor for `{}` is malformed or mismatched",
            context.subject_id
        )));
    }
    if retention_provenance.generation() != current_retention_anchor.generation
        || retention_provenance.snapshot_id() != current_retention_anchor.snapshot_id
        || retention_provenance.payload_digest() != current_retention_anchor.payload_digest
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "retention provenance `{}` generation {} does not match authoritative current snapshot `{}` generation {}",
            retention_provenance.snapshot_id(),
            retention_provenance.generation(),
            current_retention_anchor.snapshot_id,
            current_retention_anchor.generation
        )));
    }
    let record_age_days = retention_provenance.derived_record_age_days(now_epoch_seconds)?;
    let obligations = retention_provenance.obligations();
    if obligations.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "at least one retention obligation must be supplied".to_owned(),
        ));
    }

    let mut winner: Option<(u32, &str)> = None;
    let mut immutability_obligation: Option<&str> = None;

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
            immutability_obligation = Some(
                immutability_obligation.map_or(ob.obligation_id.as_str(), |prev| {
                    prev.min(ob.obligation_id.as_str())
                }),
            );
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

    legal_hold_snapshot.verify_active_at(now_epoch_seconds)?;
    if legal_hold_snapshot.tenant_id() != &context.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if legal_hold_snapshot.subject_id() != context.subject_id {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` subject `{}` does not match target subject `{}`",
            legal_hold_snapshot.snapshot_id(),
            legal_hold_snapshot.subject_id(),
            context.subject_id
        )));
    }

    let current_anchor = currentness_authority
        .load_current_legal_hold_anchor(&context.tenant_id, &context.subject_id)?;
    if current_anchor.tenant_id != context.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if current_anchor.subject_id != context.subject_id || current_anchor.generation == 0 {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold currentness anchor for `{}` is malformed or mismatched",
            context.subject_id
        )));
    }
    if legal_hold_snapshot.generation() != current_anchor.generation
        || legal_hold_snapshot.snapshot_id() != current_anchor.snapshot_id
        || legal_hold_snapshot.payload_digest() != current_anchor.payload_digest
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "legal hold snapshot `{}` generation {} does not match authoritative current snapshot `{}` generation {}",
            legal_hold_snapshot.snapshot_id(),
            legal_hold_snapshot.generation(),
            current_anchor.snapshot_id,
            current_anchor.generation
        )));
    }

    // Validate every legal hold's identifier, tenant binding, subject binding, and issuer
    // authorization before selecting the deterministic lexicographically smallest active hold.
    let mut winning_hold: Option<&str> = None;
    for hold in legal_hold_snapshot.holds() {
        if !is_canonical_identifier(&hold.hold_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "hold_id",
                value: hold.hold_id.clone(),
            });
        }
        if hold.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "hold.tenant_id",
                value: hold.tenant_id.as_str().to_owned(),
            });
        }
        if hold.tenant_id != context.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if !is_canonical_identifier(&hold.subject_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "hold.subject_id",
                value: hold.subject_id.clone(),
            });
        }
        if hold.subject_id != context.subject_id {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold `{}` subject `{}` does not match target subject `{}`",
                hold.hold_id, hold.subject_id, context.subject_id
            )));
        }
        if !context.authorized_hold_issuers.contains(&hold.issued_by) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "legal hold `{}` issuer `{}` is not authorized for tenant/subject",
                hold.hold_id, hold.issued_by
            )));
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

    let legal_hold_expires_at_epoch_seconds = legal_hold_snapshot.expires_at_epoch_seconds();
    let legal_hold_freshness_deadline_epoch_seconds = legal_hold_snapshot
        .attested_at_epoch_seconds()
        .saturating_add(MAX_ERASURE_LEGAL_HOLD_AGE_SECS);
    let retention_expires_at_epoch_seconds = retention_provenance.expires_at_epoch_seconds();
    let valid_until_epoch_seconds = legal_hold_expires_at_epoch_seconds
        .min(legal_hold_freshness_deadline_epoch_seconds)
        .min(retention_expires_at_epoch_seconds);
    if now_epoch_seconds >= valid_until_epoch_seconds {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "erasure authorization for `{}` expired at epoch {} (legal_hold_expires={}, legal_hold_freshness_deadline={}, retention_expires={})",
            context.subject_id,
            valid_until_epoch_seconds,
            legal_hold_expires_at_epoch_seconds,
            legal_hold_freshness_deadline_epoch_seconds,
            retention_expires_at_epoch_seconds
        )));
    }
    let execution_fence = ErasureExecutionFence {
        tenant_id: context.tenant_id.clone(),
        subject_id: context.subject_id.clone(),
        snapshot_id: legal_hold_snapshot.snapshot_id().to_owned(),
        generation: legal_hold_snapshot.generation(),
        snapshot_payload_digest: legal_hold_snapshot.payload_digest(),
        legal_hold_expires_at_epoch_seconds,
        legal_hold_freshness_deadline_epoch_seconds,
        retention_snapshot_id: retention_provenance.snapshot_id().to_owned(),
        retention_generation: retention_provenance.generation(),
        retention_payload_digest: retention_provenance.payload_digest(),
        retention_expires_at_epoch_seconds,
        arbitrated_at_epoch_seconds: now_epoch_seconds,
        valid_until_epoch_seconds,
    };

    if record_age_days < longest_days || immutability_obligation.is_some() {
        Ok(ErasureOutcome::PseudonymizeOnly {
            effective_retention_days: longest_days,
            governing_obligation_id: governing_id.to_owned(),
            immutability_obligation_id: immutability_obligation.map(str::to_owned),
            execution_fence,
        })
    } else {
        Ok(ErasureOutcome::PermittedErasure {
            effective_retention_days: longest_days,
            execution_fence,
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
    /// Canonical Evidence `0.2` / OCSF wire status label matching
    /// [`munio_evidence::verifier::status_from_status_id`].
    ///
    /// [`Self::NotApplicable`] projects to `"other"` (`status_id = 99`) on the wire and retains
    /// `"not_applicable"` in [`Self::evaluation_detail`] / `result.detail`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotApplicable => "other",
            Self::Unknown => "unknown",
        }
    }

    /// Canonical OCSF / Evidence `0.2` numeric `status_id` (`0 = unknown`, `1 = pass`,
    /// `3 = fail`, `99 = other`).
    #[must_use]
    pub const fn status_id(self) -> i64 {
        match self {
            Self::Pass => 1,
            Self::Fail => 3,
            Self::NotApplicable => 99,
            Self::Unknown => 0,
        }
    }

    /// Exact compliance evaluation detail label (`"pass"`, `"fail"`, `"not_applicable"`, or
    /// `"unknown"`), preserved in Evidence `0.2` `result.detail` (for `NotApplicable`) and OSCAL
    /// `evaluation-status` metadata.
    #[must_use]
    pub const fn evaluation_detail(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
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

/// Validate a NIST OSCAL / Metaschema `token` lexical identifier:
/// `^[A-Za-z_][A-Za-z0-9._-]*$` with bounded length (`1..=256`).
fn is_oscal_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

const fn days_from_unix_epoch(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0_u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse a strict canonical RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`) into
/// a non-negative Unix UTC instant `(utc_seconds, nanoseconds)` where `nanoseconds < 1_000_000_000`.
///
/// Fractional seconds (`1..=9` ASCII digits) are normalized to exact nanoseconds so same-second
/// timestamps with different fractional precisions (e.g. `.5Z` vs `.500000000Z`) and different
/// numeric offsets (e.g. `10:00:00.5Z` vs `12:00:00.50+02:00`) compare identically.
///
/// Rejects `-00:00` (RFC 3339 section 4.3 unknown local offset) because compliance evidence and
/// OSCAL exports require a known UTC instant; `Z` and `+00:00` are accepted.
fn parse_rfc3339_utc_instant(raw: &str) -> Option<(u64, u32)> {
    let b = raw.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_ascii_digits(&b[0..4])?;
    let month = parse_ascii_digits(&b[5..7])?;
    let day = parse_ascii_digits(&b[8..10])?;
    let hour = parse_ascii_digits(&b[11..13])?;
    let minute = parse_ascii_digits(&b[14..16])?;
    let second = parse_ascii_digits(&b[17..19])?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut rest = &b[19..];
    let mut nanos = 0_u32;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac_len = after_dot
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        let frac_val = parse_ascii_digits(&after_dot[..frac_len])?;
        let scale = 10_u32.pow(u32::try_from(9 - frac_len).ok()?);
        nanos = frac_val * scale;
        rest = &after_dot[frac_len..];
    }
    let offset_seconds: i64 = match rest {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), h0, h1, b':', m0, m1] => {
            let off_h = parse_ascii_digits(&[*h0, *h1])?;
            let off_m = parse_ascii_digits(&[*m0, *m1])?;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            if *sign == b'-' && off_h == 0 && off_m == 0 {
                return None;
            }
            let mag = i64::from(off_h) * 3_600 + i64::from(off_m) * 60;
            if *sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };
    let days = days_from_unix_epoch(i64::from(year), i64::from(month), i64::from(day));
    let local_secs =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = u64::try_from(local_secs - offset_seconds).ok()?;
    // Reject offsets whose converted UTC instant falls outside 1970..=9999.
    let _ = civil_from_unix_days(i64::try_from(utc_secs / 86_400).ok()?)?;
    Some((utc_secs, nanos))
}

fn civil_from_unix_days(days_since_epoch: i64) -> Option<(u32, u32, u32)> {
    let z = days_since_epoch.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year_i64 = if m <= 2 { y + 1 } else { y };
    let year = u32::try_from(year_i64).ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let month = u32::try_from(m).ok()?;
    let day = u32::try_from(d).ok()?;
    Some((year, month, day))
}

/// Format a non-negative Unix UTC instant `(utc_secs, nanos)` into its canonical RFC 3339 UTC
/// representation (`YYYY-MM-DDTHH:MM:SSZ` when `nanos == 0`, or
/// `YYYY-MM-DDTHH:MM:SS.<minimal-frac>Z` with trailing fractional zeroes stripped).
fn format_canonical_rfc3339_utc(utc_secs: u64, nanos: u32) -> Option<String> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    let days = i64::try_from(utc_secs / 86_400).ok()?;
    let (year, month, day) = civil_from_unix_days(days)?;
    let rem = u32::try_from(utc_secs % 86_400).ok()?;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    if nanos == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let frac_padded = format!("{nanos:09}");
        let frac = frac_padded.trim_end_matches('0');
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac}Z"
        ))
    }
}

fn parse_and_canonicalize_rfc3339_utc(raw: &str) -> Option<((u64, u32), String)> {
    let instant = parse_rfc3339_utc_instant(raw)?;
    let canonical = format_canonical_rfc3339_utc(instant.0, instant.1)?;
    Some((instant, canonical))
}

/// Verify that a normalized UTC calendar date falls within the domain accepted by the released
/// NIST OSCAL `1.2.3` `DateTimeWithTimezoneDatatype` schema regex.
///
/// The published OSCAL `1.2.3` regex restricts four-digit years to `1900..=2999` and, because of
/// an unparenthesized alternation in its leap-day branch
/// (`(19|2[0-9](0[48]|[2468][048]|[13579][26]))-02-29`), rejects every four-digit `19xx-02-29`
/// date while accepting Gregorian leap days from `2000-02-29` through `2996-02-29`.
fn is_valid_oscal_utc_date(year: u32, month: u32, day: u32) -> bool {
    year <= 2999 && !(year < 2000 && month == 2 && day == 29)
}

/// Parse and canonicalize an RFC 3339 timestamp to UTC (`...Z`), additionally rejecting normalized
/// UTC dates outside the released NIST OSCAL `1.2.3` `DateTimeWithTimezoneDatatype` domain.
fn parse_and_canonicalize_oscal_rfc3339_utc(raw: &str) -> Option<((u64, u32), String)> {
    let (instant, canonical) = parse_and_canonicalize_rfc3339_utc(raw)?;
    let days = i64::try_from(instant.0 / 86_400).ok()?;
    let (year, month, day) = civil_from_unix_days(days)?;
    is_valid_oscal_utc_date(year, month, day).then_some((instant, canonical))
}

/// Validate a canonical lowercase RFC 4122 version 4 or version 5 UUID as required by NIST OSCAL
/// `1.2.3` (`^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).
#[must_use]
pub fn is_valid_oscal_uuid(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            14 => {
                if ch != b'4' && ch != b'5' {
                    return false;
                }
            }
            19 => {
                if !matches!(ch, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

fn format_uuid_bytes(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (i, &byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Deterministically derive a NIST OSCAL `1.2.3`-compatible v5-shaped UUID from domain-separated
/// SHA-256 (`DOMAIN_POLICY_OSCAL_UUID_SHA256`).
///
/// The NIST OSCAL `1.2.3` UUID schema regex strictly requires version nibble `[45]` and RFC 4122
/// variant `[89ab]`. Rather than introducing legacy SHA-1 (RFC 4122 / RFC 9562 name-based UUIDv5),
/// Munio truncates a domain-separated SHA-256 digest and explicitly sets version nibble `0x50` and
/// variant `0x80`. Callers must treat derived identifiers as Munio-scoped deterministic OSCAL
/// `1.2.3` UUIDs, NOT standard RFC 9562 SHA-1 UUIDv5 values.
fn derive_oscal_uuid(kind: &str, parts: &[&str]) -> Result<String, PolicyError> {
    let mut payload = Vec::new();
    let kind_len = u64::try_from(kind.len())
        .map_err(|_| PolicyError::InvalidDocument("OSCAL UUID kind length overflow".to_owned()))?;
    payload.extend_from_slice(&kind_len.to_be_bytes());
    payload.extend_from_slice(kind.as_bytes());
    for part in parts {
        let part_len = u64::try_from(part.len()).map_err(|_| {
            PolicyError::InvalidDocument("OSCAL UUID part length overflow".to_owned())
        })?;
        payload.extend_from_slice(&part_len.to_be_bytes());
        payload.extend_from_slice(part.as_bytes());
    }
    let digest = try_sha256_domain(DOMAIN_POLICY_OSCAL_UUID_SHA256_TAG, &payload)
        .map_err(PolicyError::Digest)?;
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&digest.as_bytes()[..16]);
    // Intentionally set version nibble `0x50` and RFC 4122 variant `0x80` on disjoint masked
    // nibbles to satisfy the NIST OSCAL 1.2.3 UUID pattern (`[45]`) using SHA-256 rather than
    // legacy SHA-1; this is NOT an RFC 9562 / RFC 4122 SHA-1 name-based UUIDv5.
    uuid[6] = 0x50 + (uuid[6] & 0x0f);
    uuid[8] = 0x80 + (uuid[8] & 0x3f);
    Ok(format_uuid_bytes(&uuid))
}

fn oscal_prop(name: &str, value: String) -> JsonValue {
    let mut prop = BTreeMap::new();
    prop.insert("name".to_owned(), JsonValue::String(name.to_owned()));
    prop.insert(
        "ns".to_owned(),
        JsonValue::String(MUNIO_OSCAL_NS.to_owned()),
    );
    prop.insert("value".to_owned(), JsonValue::String(value));
    JsonValue::Object(prop)
}

/// Unsigned Evidence `0.2` `compliance-assessment` projection paired with its exact
/// domain-separated outer signing payload (`DOMAIN_EVIDENCE_OUTER_SIGNING_V1 || pre_canonical`).
///
/// The unsigned record contains `signature: { signer, algorithm }` only and intentionally omits
/// `signature.digest` and `signature.value`. Call [`Self::attach_signature`] with raw
/// cryptographic signature bytes computed over [`Self::signing_payload`] to produce a complete
/// Evidence `0.2` JSON object where `signature.digest` equals
/// `sha256:<hex(sha256(raw_signature_bytes))>` and `signature.value` holds the strict RFC 4648
/// standard Base64 encoding verified by `munio_evidence::verifier::verify_evidence_authenticated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedComplianceAssessmentEvidence {
    unsigned_record: JsonValue,
    signing_payload: Vec<u8>,
}

impl UnsignedComplianceAssessmentEvidence {
    /// Unsigned Evidence `0.2` JSON object (`signature` retains `signer` and `algorithm` only).
    #[must_use]
    pub const fn unsigned_record(&self) -> &JsonValue {
        &self.unsigned_record
    }

    /// Exact domain-separated outer signing payload bytes
    /// (`DOMAIN_EVIDENCE_OUTER_SIGNING_V1 || pre_canonical`) that the caller must sign.
    #[must_use]
    pub fn signing_payload(&self) -> &[u8] {
        &self.signing_payload
    }

    /// Attach raw cryptographic signature bytes produced over [`Self::signing_payload`], setting
    /// `signature.digest` to `sha256:<hex(sha256(raw_signature_bytes))>` and `signature.value` to
    /// the strict RFC 4648 standard Base64 encoding of `raw_signature_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidDocument`] if `raw_signature_bytes` is empty or the internal
    /// record skeleton is malformed, [`PolicyError::BoundExceeded`] if the Base64-encoded
    /// signature exceeds [`MAX_SIGNATURE_VALUE_BYTES`], or [`PolicyError::Digest`] if SHA-256
    /// computation fails.
    pub fn attach_signature(self, raw_signature_bytes: &[u8]) -> Result<JsonValue, PolicyError> {
        if raw_signature_bytes.is_empty() {
            return Err(PolicyError::InvalidDocument(
                "signature bytes must not be empty".to_owned(),
            ));
        }
        let encoded_sig = encode_standard(raw_signature_bytes);
        if encoded_sig.len() > MAX_SIGNATURE_VALUE_BYTES {
            return Err(PolicyError::BoundExceeded {
                collection: "signature.value",
                max: MAX_SIGNATURE_VALUE_BYTES,
                found: encoded_sig.len(),
            });
        }
        let sig_digest_hex = try_sha256(raw_signature_bytes)
            .map_err(PolicyError::Digest)?
            .to_hex();

        let JsonValue::Object(mut root) = self.unsigned_record else {
            return Err(PolicyError::InvalidDocument(
                "unsigned evidence record must be a JSON object".to_owned(),
            ));
        };
        let Some(JsonValue::Object(sig_obj)) = root.get_mut("signature") else {
            return Err(PolicyError::InvalidDocument(
                "unsigned evidence record is missing `signature` object".to_owned(),
            ));
        };
        sig_obj.insert(
            "digest".to_owned(),
            JsonValue::String(format!("sha256:{sig_digest_hex}")),
        );
        sig_obj.insert("value".to_owned(), JsonValue::String(encoded_sig));
        Ok(JsonValue::Object(root))
    }
}

/// Sort control mappings into canonical order and fail closed on duplicates.
fn canonicalize_control_mappings<'a>(
    mappings: &'a [ControlMapping],
    record_id: &str,
) -> Result<Vec<&'a ControlMapping>, PolicyError> {
    let mut sorted: Vec<&ControlMapping> = mappings.iter().collect();
    sorted.sort_by(|a, b| {
        (
            a.framework.as_str(),
            a.framework_version.as_str(),
            a.control_id.as_str(),
            a.mapping_version.as_str(),
        )
            .cmp(&(
                b.framework.as_str(),
                b.framework_version.as_str(),
                b.control_id.as_str(),
                b.mapping_version.as_str(),
            ))
    });
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate control mapping `{} {} {} (v{})` on record `{record_id}`",
                pair[0].framework,
                pair[0].framework_version,
                pair[0].control_id,
                pair[0].mapping_version
            )));
        }
    }
    Ok(sorted)
}

/// Project a compliance check input into an unsigned Evidence `0.2` record (`compliance_assessment`
/// profile) alongside the exact domain-separated signing payload.
///
/// Control mappings are canonically sorted by `(framework, framework_version, control_id,
/// mapping_version)` and duplicate mappings fail closed so projections are permutation-invariant.
///
/// Callers pass `signing_payload` to their ML-DSA / Ed25519 signer and then invoke
/// [`UnsignedComplianceAssessmentEvidence::attach_signature`] to bind `signature.digest`
/// (`sha256:<hex(sha256(raw_signature_bytes))>`) and `signature.value` (Base64) before submitting
/// the canonical JSON to `munio_evidence::verifier::verify_evidence_authenticated`.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::ComplianceAdmissionDenied`],
/// [`PolicyError::BoundExceeded`], or [`PolicyError::Mcj1`] if identifiers or timestamps are
/// malformed, any supplied admission token is expired or revoked according to `revocation_checker`
/// at `now_epoch_seconds`, `admitted_pack` does not admit `(input.pack_id, input.pack_version)`,
/// `mappings` is empty, contains duplicates, or exceeds [`MAX_MAPPINGS_PER_CHECK`], any mapping
/// references an unadmitted framework or framework version, or canonicalization fails.
pub fn project_evidence_02_compliance_assessment(
    input: &ComplianceCheckInput,
    admitted_pack: &AdmittedCompliancePack,
    crosswalk_admitted_packs: &[AdmittedCompliancePack],
    now_epoch_seconds: u64,
    revocation_checker: &dyn DistributionRightsRevocationChecker,
) -> Result<UnsignedComplianceAssessmentEvidence, PolicyError> {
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
    ] {
        if !is_evidence_token(val) {
            return Err(PolicyError::InvalidIdentifier {
                field,
                value: val.to_owned(),
            });
        }
    }
    admitted_pack.verify_active_with_revocation(now_epoch_seconds, revocation_checker)?;
    admitted_pack.verify_tenant(&input.tenant_id)?;
    if admitted_pack.pack_id() != input.pack_id {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{}` is not admitted by token for `{}`",
            input.pack_id,
            admitted_pack.pack_id()
        )));
    }
    if input.pack_version != admitted_pack.framework_version() {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance pack `{}` version `{}` does not match admitted catalog version `{}`",
            input.pack_id,
            input.pack_version,
            admitted_pack.framework_version()
        )));
    }
    let mut seen_pack_ids: BTreeSet<&str> = BTreeSet::new();
    seen_pack_ids.insert(admitted_pack.pack_id());
    let mut admitted_controls_by_framework: BTreeMap<(&str, &str), BTreeSet<&str>> =
        BTreeMap::new();
    admitted_controls_by_framework
        .entry((admitted_pack.framework(), admitted_pack.framework_version()))
        .or_default()
        .extend(
            admitted_pack
                .inspected_control_ids()
                .iter()
                .map(String::as_str),
        );
    for cw in crosswalk_admitted_packs {
        cw.verify_active_with_revocation(now_epoch_seconds, revocation_checker)?;
        cw.verify_tenant(&input.tenant_id)?;
        if !seen_pack_ids.insert(cw.pack_id()) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate admitted compliance pack `{}` in crosswalk_admitted_packs",
                cw.pack_id()
            )));
        }
        admitted_controls_by_framework
            .entry((cw.framework(), cw.framework_version()))
            .or_default()
            .extend(cw.inspected_control_ids().iter().map(String::as_str));
    }
    let Some((collected_instant, collected_at_canonical)) =
        parse_and_canonicalize_rfc3339_utc(&input.collected_at_rfc3339)
    else {
        return Err(PolicyError::InvalidIdentifier {
            field: "collected_at_rfc3339",
            value: input.collected_at_rfc3339.clone(),
        });
    };
    if collected_instant
        > (
            now_epoch_seconds.saturating_add(MAX_EVIDENCE_CLOCK_SKEW_SECS),
            0,
        )
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "compliance check `{}` collected_at_rfc3339 exceeds now_epoch_seconds + {}s skew",
            input.record_id, MAX_EVIDENCE_CLOCK_SKEW_SECS
        )));
    }
    if input.mappings.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "compliance assessment requires at least one control mapping".to_owned(),
        ));
    }
    if input.mappings.len() > MAX_MAPPINGS_PER_CHECK {
        return Err(PolicyError::BoundExceeded {
            collection: "mappings",
            max: MAX_MAPPINGS_PER_CHECK,
            found: input.mappings.len(),
        });
    }
    let sorted_mappings = canonicalize_control_mappings(&input.mappings, &input.record_id)?;
    for m in &sorted_mappings {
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
        let Some(admitted_controls) = admitted_controls_by_framework
            .get(&(m.framework.as_str(), m.framework_version.as_str()))
        else {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "control mapping framework `{}` version `{}` is not admitted by pack `{}` or any active crosswalk pack",
                m.framework, m.framework_version, input.pack_id
            )));
        };
        if !admitted_controls.contains(m.control_id.as_str()) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "control mapping `{}` for framework `{}` version `{}` is not present in the admitted control manifest",
                m.control_id, m.framework, m.framework_version
            )));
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
        JsonValue::String(collected_at_canonical),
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

    let mut mappings_arr = Vec::with_capacity(sorted_mappings.len());
    for m in sorted_mappings {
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
    if input.status == ComplianceCheckStatus::NotApplicable {
        result.insert(
            "detail".to_owned(),
            JsonValue::String(input.status.evaluation_detail().to_owned()),
        );
    }
    root.insert("result".to_owned(), JsonValue::Object(result));

    // Build unsigned signature skeleton (`signer` + `algorithm` only) and compute the exact
    // domain-separated outer signing payload matching `munio-evidence`'s
    // `DOMAIN_EVIDENCE_OUTER_SIGNING_V1 || pre_canonical` framing.
    let mut sig_skeleton = BTreeMap::new();
    sig_skeleton.insert("signer".to_owned(), JsonValue::String(input.signer.clone()));
    sig_skeleton.insert(
        "algorithm".to_owned(),
        JsonValue::String(input.signature_algorithm.clone()),
    );
    root.insert("signature".to_owned(), JsonValue::Object(sig_skeleton));

    let unsigned_record = JsonValue::Object(root);
    let pre_canonical = unsigned_record
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let mut signing_payload =
        Vec::with_capacity(DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len() + pre_canonical.len());
    signing_payload.extend_from_slice(DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    signing_payload.extend_from_slice(pre_canonical.as_bytes());

    Ok(UnsignedComplianceAssessmentEvidence {
        unsigned_record,
        signing_payload,
    })
}

/// Deterministic OSCAL `1.2.3` assessment-results export bundle with its companion
/// `assessment-plan` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OscalExportBundle {
    /// Canonical MCJ-1 JSON representation of the OSCAL `assessment-results` document.
    pub canonical_json: String,
    /// Domain-separated SHA-256 digest of `canonical_json` under
    /// [`DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG`].
    pub digest: Sha256Digest,
    /// Canonical MCJ-1 JSON representation of the companion OSCAL `assessment-plan` document
    /// referenced by `assessment-results.import-ap` through `back-matter.resources`.
    pub assessment_plan_canonical_json: String,
    /// Domain-separated SHA-256 digest of `assessment_plan_canonical_json` under
    /// [`DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG`].
    pub assessment_plan_digest: Sha256Digest,
}

fn enforce_oscal_mcj1_budget(root: &JsonValue) -> Result<(), PolicyError> {
    let mut nodes: usize = 0;
    let mut string_bytes: usize = 0;
    let mut stack: Vec<&JsonValue> = vec![root];
    while let Some(value) = stack.pop() {
        nodes = nodes.saturating_add(1);
        if nodes > MCJ1_MAX_NODES {
            return Err(PolicyError::BoundExceeded {
                collection: "oscal_export_nodes",
                max: MCJ1_MAX_NODES,
                found: nodes,
            });
        }
        match value {
            JsonValue::String(s) => {
                string_bytes = string_bytes.saturating_add(s.len());
                if string_bytes > MCJ1_MAX_STRING_BYTES {
                    return Err(PolicyError::BoundExceeded {
                        collection: "oscal_export_string_bytes",
                        max: MCJ1_MAX_STRING_BYTES,
                        found: string_bytes,
                    });
                }
            }
            JsonValue::Array(items) => {
                stack.extend(items.iter());
            }
            JsonValue::Object(map) => {
                for (k, v) in map {
                    string_bytes = string_bytes.saturating_add(k.len());
                    if string_bytes > MCJ1_MAX_STRING_BYTES {
                        return Err(PolicyError::BoundExceeded {
                            collection: "oscal_export_string_bytes",
                            max: MCJ1_MAX_STRING_BYTES,
                            found: string_bytes,
                        });
                    }
                    stack.push(v);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
        }
    }
    Ok(())
}

fn canonicalize_oscal_document(doc: &JsonValue) -> Result<String, PolicyError> {
    enforce_oscal_mcj1_budget(doc)?;
    doc.to_canonical_string().map_err(PolicyError::Mcj1)
}

fn compute_check_content_digest_hex(
    chk: &ComplianceCheckInput,
    collected_at_canonical: &str,
    sorted_mappings: &[&ControlMapping],
) -> Result<String, PolicyError> {
    let mapping_values: Vec<JsonValue> = sorted_mappings
        .iter()
        .map(|m| {
            let mut obj = BTreeMap::new();
            obj.insert(
                "control_id".to_owned(),
                JsonValue::String(m.control_id.clone()),
            );
            obj.insert(
                "framework".to_owned(),
                JsonValue::String(m.framework.clone()),
            );
            obj.insert(
                "framework_version".to_owned(),
                JsonValue::String(m.framework_version.clone()),
            );
            obj.insert(
                "mapping_version".to_owned(),
                JsonValue::String(m.mapping_version.clone()),
            );
            JsonValue::Object(obj)
        })
        .collect();
    let mut obj = BTreeMap::new();
    obj.insert(
        "asset_id".to_owned(),
        JsonValue::String(chk.asset_id.clone()),
    );
    obj.insert(
        "check_id".to_owned(),
        JsonValue::String(chk.check_id.clone()),
    );
    obj.insert(
        "collected_at_rfc3339".to_owned(),
        JsonValue::String(collected_at_canonical.to_owned()),
    );
    obj.insert("mappings".to_owned(), JsonValue::Array(mapping_values));
    obj.insert("pack_id".to_owned(), JsonValue::String(chk.pack_id.clone()));
    obj.insert(
        "pack_version".to_owned(),
        JsonValue::String(chk.pack_version.clone()),
    );
    obj.insert(
        "policy_revision_digest".to_owned(),
        JsonValue::String(chk.policy_revision_digest.to_hex()),
    );
    obj.insert(
        "record_id".to_owned(),
        JsonValue::String(chk.record_id.clone()),
    );
    obj.insert(
        "status".to_owned(),
        JsonValue::String(chk.status.evaluation_detail().to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(chk.tenant_id.as_str().to_owned()),
    );
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    Ok(try_sha256_domain(
        DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG,
        canonical.as_bytes(),
    )
    .map_err(PolicyError::Digest)?
    .to_hex())
}

fn compute_export_content_digest_hex(
    tenant_id: &TenantId,
    generated_at_canonical: &str,
    check_content_digests: &[String],
) -> Result<String, PolicyError> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "check_content_digests".to_owned(),
        JsonValue::Array(
            check_content_digests
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    obj.insert(
        "generated_at_rfc3339".to_owned(),
        JsonValue::String(generated_at_canonical.to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    Ok(try_sha256_domain(
        DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG,
        canonical.as_bytes(),
    )
    .map_err(PolicyError::Digest)?
    .to_hex())
}

/// Export compliance check results into a deterministic, schema-valid NIST OSCAL `1.2.3`
/// `assessment-results` canonical JSON document paired with its companion `assessment-plan`
/// document.
///
/// Every referenced compliance pack and every control mapping `(framework, framework_version)`
/// must be covered by an active (non-expired at `now_epoch_seconds`) sealed
/// [`AdmittedCompliancePack`] token in `admitted_packs` with matching `pack_id` and catalog
/// `framework_version`. Duplicate `pack_id` tokens in `admitted_packs` and duplicate control
/// mappings within a check fail closed, mappings are canonically sorted, and RFC 3339 timestamps
/// are normalized to canonical UTC (`Z` with minimal fractional digits) so exports are both
/// permutation-invariant and timezone-representation-invariant. Each export is bounded to at most
/// [`MAX_OSCAL_EXPORT_CHECKS`] checks, [`MAX_MAPPINGS_PER_CHECK`] mappings per check, and
/// aggregate MCJ-1 canonicalization budgets ([`MCJ1_MAX_NODES`] JSON nodes and
/// [`MCJ1_MAX_STRING_BYTES`] cumulative UTF-8 string bytes, enforced up front via
/// [`PolicyError::BoundExceeded`]).
///
/// Document, result, observation, finding, and back-matter resource UUIDs are deterministically
/// derived from domain-separated SHA-256 (`DOMAIN_POLICY_OSCAL_UUID_SHA256`) with OSCAL `1.2.3`
/// v5-shaped version/variant bits (not legacy RFC 4122 SHA-1 UUIDv5) over `export_id`,
/// `tenant_id`, and canonical content digests so identical inputs remain reproducible while any
/// content mutation under a reused `export_id` yields fresh OSCAL UUIDs (preventing silent
/// document identity aliasing). The caller-supplied `export_id` is preserved in
/// `assessment-results.metadata.props["export-request-id"]`, while `inventory-items` subject UUIDs
/// remain stable per `(tenant_id, asset_id)`.
///
/// Internal referential integrity is self-contained and schema-conformant against official NIST
/// OSCAL `1.2.3` JSON schemas:
/// - `assessment-results.import-ap.href` resolves to a `back-matter.resources` entry pointing to
///   `assessment-plan.json` with a standard SHA-256 hash of `assessment_plan_canonical_json`,
/// - every `finding.target.target-id` resolves to a unique `part.id` declared in
///   `local-definitions.objectives-and-methods`,
/// - every `observation.subjects[].subject-uuid` resolves to an entry declared in
///   `result.local-definitions.inventory-items`, and
/// - every `finding` links to its observation via standard NIST OSCAL `1.2.3`
///   `finding.related-observations[].observation-uuid`.
///
/// # Errors
///
/// Returns [`PolicyError`] if `export_id` is not a valid RFC 4122 v4/v5 UUID, `tenant_id` is nil,
/// timestamps are not strict RFC 3339 (non-negative UTC epoch, rejecting `-00:00`) or normalize to
/// a UTC calendar date outside the released NIST OSCAL `1.2.3` `DateTimeWithTimezoneDatatype`
/// domain (`1970..=2999`, excluding `19xx-02-29`),
/// `generated_at_rfc3339` exceeds `now_epoch_seconds + MAX_EVIDENCE_CLOCK_SKEW_SECS`, any check's
/// `collected_at_rfc3339` is later than `generated_at_rfc3339`, `checks` is empty or exceeds
/// [`MAX_OSCAL_EXPORT_CHECKS`], any check's `mappings` is empty, contains duplicates, or exceeds
/// [`MAX_MAPPINGS_PER_CHECK`], any pack token is expired or revoked according to
/// `revocation_checker` at `now_epoch_seconds`, any check's pack, version, or mapping
/// `(framework, framework_version)` is not admitted by `admitted_packs`, any `check_id` or
/// `control_id` violates OSCAL token syntax, duplicate `record_id` values or cross-tenant records
/// are supplied, or MCJ-1/digest computation fails.
pub fn export_oscal_1_2_assessment_results(
    export_id: &str,
    tenant_id: TenantId,
    generated_at_rfc3339: &str,
    now_epoch_seconds: u64,
    checks: &[ComplianceCheckInput],
    admitted_packs: &[AdmittedCompliancePack],
    revocation_checker: &dyn DistributionRightsRevocationChecker,
) -> Result<OscalExportBundle, PolicyError> {
    if !is_valid_oscal_uuid(export_id) {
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
    let Some((generated_instant, generated_at_canonical)) =
        parse_and_canonicalize_oscal_rfc3339_utc(generated_at_rfc3339)
    else {
        return Err(PolicyError::InvalidIdentifier {
            field: "generated_at_rfc3339",
            value: generated_at_rfc3339.to_owned(),
        });
    };
    if generated_instant
        > (
            now_epoch_seconds.saturating_add(MAX_EVIDENCE_CLOCK_SKEW_SECS),
            0,
        )
    {
        return Err(PolicyError::ComplianceAdmissionDenied(format!(
            "OSCAL export generated_at_rfc3339 `{generated_at_rfc3339}` exceeds caller clock {now_epoch_seconds} by more than {MAX_EVIDENCE_CLOCK_SKEW_SECS}s"
        )));
    }
    if checks.is_empty() {
        return Err(PolicyError::ComplianceAdmissionDenied(
            "OSCAL export requires at least one compliance check result".to_owned(),
        ));
    }
    if checks.len() > MAX_OSCAL_EXPORT_CHECKS {
        return Err(PolicyError::BoundExceeded {
            collection: "checks",
            max: MAX_OSCAL_EXPORT_CHECKS,
            found: checks.len(),
        });
    }

    let mut admitted_by_id: BTreeMap<&str, &AdmittedCompliancePack> = BTreeMap::new();
    let mut admitted_controls_by_framework: BTreeMap<(&str, &str), BTreeSet<&str>> =
        BTreeMap::new();
    for pack in admitted_packs {
        pack.verify_active_with_revocation(now_epoch_seconds, revocation_checker)?;
        pack.verify_tenant(&tenant_id)?;
        if admitted_by_id.insert(pack.pack_id(), pack).is_some() {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate admitted compliance pack `{}` in admitted_packs",
                pack.pack_id()
            )));
        }
        admitted_controls_by_framework
            .entry((pack.framework(), pack.framework_version()))
            .or_default()
            .extend(pack.inspected_control_ids().iter().map(String::as_str));
    }

    let mut sorted_checks: Vec<&ComplianceCheckInput> = checks.iter().collect();
    sorted_checks.sort_by(|a, b| a.record_id.cmp(&b.record_id));

    let mut observations = Vec::with_capacity(sorted_checks.len());
    let mut findings = Vec::with_capacity(sorted_checks.len());
    let mut check_content_digests = Vec::with_capacity(sorted_checks.len());
    let mut seen_record_ids = BTreeSet::new();
    let mut reviewed_controls_by_framework: BTreeMap<(String, String), BTreeSet<String>> =
        BTreeMap::new();
    let mut inventory_items_by_uuid: BTreeMap<String, String> = BTreeMap::new();
    type PackCheckObjectiveEntry = (String, BTreeSet<(String, String, String)>);
    let mut objectives_by_pack_check: BTreeMap<(String, String), PackCheckObjectiveEntry> =
        BTreeMap::new();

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
        if !is_oscal_token(&chk.check_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "check_id",
                value: chk.check_id.clone(),
            });
        }
        if !is_evidence_token(&chk.pack_version) {
            return Err(PolicyError::InvalidIdentifier {
                field: "pack_version",
                value: chk.pack_version.clone(),
            });
        }
        let Some(admitted) = admitted_by_id.get(chk.pack_id.as_str()) else {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance pack `{}` has no admitted pack token for OSCAL export",
                chk.pack_id
            )));
        };
        if chk.pack_version != admitted.framework_version() {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance pack `{}` version `{}` does not match admitted catalog version `{}`",
                chk.pack_id,
                chk.pack_version,
                admitted.framework_version()
            )));
        }
        let Some((collected_instant, collected_at_canonical)) =
            parse_and_canonicalize_oscal_rfc3339_utc(&chk.collected_at_rfc3339)
        else {
            return Err(PolicyError::InvalidIdentifier {
                field: "collected_at_rfc3339",
                value: chk.collected_at_rfc3339.clone(),
            });
        };
        if collected_instant > generated_instant {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance check `{}` collected_at_rfc3339 `{}` is later than export generated_at_rfc3339 `{generated_at_rfc3339}`",
                chk.record_id, chk.collected_at_rfc3339
            )));
        }
        if chk.mappings.is_empty() {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "compliance check `{}` requires at least one control mapping for OSCAL export",
                chk.record_id
            )));
        }
        if chk.mappings.len() > MAX_MAPPINGS_PER_CHECK {
            return Err(PolicyError::BoundExceeded {
                collection: "mappings",
                max: MAX_MAPPINGS_PER_CHECK,
                found: chk.mappings.len(),
            });
        }
        let sorted_mappings = canonicalize_control_mappings(&chk.mappings, &chk.record_id)?;
        let objective_id = format!(
            "obj-{}",
            derive_oscal_uuid("objective", &[chk.pack_id.as_str(), chk.check_id.as_str()])?
        );
        for m in &sorted_mappings {
            for (field, val) in [
                ("mappings.framework", m.framework.as_str()),
                ("mappings.framework_version", m.framework_version.as_str()),
                ("mappings.mapping_version", m.mapping_version.as_str()),
            ] {
                if !is_evidence_token(val) {
                    return Err(PolicyError::InvalidIdentifier {
                        field,
                        value: val.to_owned(),
                    });
                }
            }
            if !is_oscal_token(&m.control_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "mappings.control_id",
                    value: m.control_id.clone(),
                });
            }
            let Some(admitted_controls) = admitted_controls_by_framework
                .get(&(m.framework.as_str(), m.framework_version.as_str()))
            else {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "control mapping framework `{}` version `{}` on check `{}` has no active admitted pack token",
                    m.framework, m.framework_version, chk.record_id
                )));
            };
            if !admitted_controls.contains(m.control_id.as_str()) {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "control mapping `{}` for framework `{}` version `{}` on check `{}` is not present in the admitted control manifest",
                    m.control_id, m.framework, m.framework_version, chk.record_id
                )));
            }
            reviewed_controls_by_framework
                .entry((m.framework.clone(), m.framework_version.clone()))
                .or_default()
                .insert(m.control_id.clone());
            objectives_by_pack_check
                .entry((chk.pack_id.clone(), chk.check_id.clone()))
                .or_insert_with(|| (objective_id.clone(), BTreeSet::new()))
                .1
                .insert((
                    m.control_id.clone(),
                    m.framework.clone(),
                    m.framework_version.clone(),
                ));
        }
        if !seen_record_ids.insert(chk.record_id.as_str()) {
            return Err(PolicyError::ComplianceAdmissionDenied(format!(
                "duplicate compliance check record_id `{}`",
                chk.record_id
            )));
        }

        let check_content_digest_hex =
            compute_check_content_digest_hex(chk, &collected_at_canonical, &sorted_mappings)?;
        let obs_uuid = derive_oscal_uuid(
            "observation",
            &[
                export_id,
                tenant_id.as_str(),
                chk.record_id.as_str(),
                &check_content_digest_hex,
            ],
        )?;
        let subject_uuid =
            derive_oscal_uuid("subject", &[tenant_id.as_str(), chk.asset_id.as_str()])?;
        inventory_items_by_uuid
            .entry(subject_uuid.clone())
            .or_insert_with(|| chk.asset_id.clone());
        let finding_uuid = derive_oscal_uuid(
            "finding",
            &[
                export_id,
                tenant_id.as_str(),
                chk.record_id.as_str(),
                &check_content_digest_hex,
            ],
        )?;
        check_content_digests.push(check_content_digest_hex);

        let mut subject = BTreeMap::new();
        subject.insert("subject-uuid".to_owned(), JsonValue::String(subject_uuid));
        subject.insert(
            "type".to_owned(),
            JsonValue::String("inventory-item".to_owned()),
        );
        subject.insert("title".to_owned(), JsonValue::String(chk.asset_id.clone()));

        let mut obs = BTreeMap::new();
        obs.insert("uuid".to_owned(), JsonValue::String(obs_uuid.clone()));
        obs.insert(
            "title".to_owned(),
            JsonValue::String(format!(
                "Compliance check {} on {}",
                chk.check_id, chk.asset_id
            )),
        );
        obs.insert(
            "description".to_owned(),
            JsonValue::String(format!(
                "Observed {} check {} ({}) on asset {}.",
                chk.pack_id,
                chk.check_id,
                chk.status.evaluation_detail(),
                chk.asset_id
            )),
        );
        obs.insert(
            "methods".to_owned(),
            JsonValue::Array(vec![JsonValue::String("EXAMINE".to_owned())]),
        );
        obs.insert(
            "collected".to_owned(),
            JsonValue::String(collected_at_canonical),
        );
        obs.insert(
            "subjects".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(subject)]),
        );
        obs.insert(
            "props".to_owned(),
            JsonValue::Array(vec![
                oscal_prop("record-id", chk.record_id.clone()),
                oscal_prop("asset-id", chk.asset_id.clone()),
                oscal_prop("pack-id", chk.pack_id.clone()),
                oscal_prop("pack-version", chk.pack_version.clone()),
                oscal_prop(
                    "policy-revision-digest",
                    format!("sha256:{}", chk.policy_revision_digest.to_hex()),
                ),
                oscal_prop(
                    "evaluation-status",
                    chk.status.evaluation_detail().to_owned(),
                ),
            ]),
        );
        observations.push(JsonValue::Object(obs));

        let (state, reason, remarks) = match chk.status {
            ComplianceCheckStatus::Pass => ("satisfied", "pass", None),
            ComplianceCheckStatus::Fail => ("not-satisfied", "fail", None),
            ComplianceCheckStatus::NotApplicable => (
                "not-satisfied",
                "other",
                Some(
                    "Original evaluation status was not_applicable; mapped fail-closed to OSCAL not-satisfied with evaluation-status prop.",
                ),
            ),
            ComplianceCheckStatus::Unknown => (
                "not-satisfied",
                "other",
                Some(
                    "Original evaluation status was unknown; mapped fail-closed to OSCAL not-satisfied with evaluation-status prop.",
                ),
            ),
        };
        let mut status_obj = BTreeMap::new();
        status_obj.insert("state".to_owned(), JsonValue::String(state.to_owned()));
        status_obj.insert("reason".to_owned(), JsonValue::String(reason.to_owned()));
        if let Some(note) = remarks {
            status_obj.insert("remarks".to_owned(), JsonValue::String(note.to_owned()));
        }

        let mut target = BTreeMap::new();
        target.insert(
            "type".to_owned(),
            JsonValue::String("objective-id".to_owned()),
        );
        target.insert("target-id".to_owned(), JsonValue::String(objective_id));
        target.insert("status".to_owned(), JsonValue::Object(status_obj));

        let mut related_obs = BTreeMap::new();
        related_obs.insert("observation-uuid".to_owned(), JsonValue::String(obs_uuid));

        let mut finding = BTreeMap::new();
        finding.insert("uuid".to_owned(), JsonValue::String(finding_uuid));
        finding.insert(
            "title".to_owned(),
            JsonValue::String(format!(
                "Finding for check {} ({})",
                chk.check_id, chk.record_id
            )),
        );
        finding.insert(
            "description".to_owned(),
            JsonValue::String(format!(
                "Evaluation outcome for check {} under pack {} {}.",
                chk.check_id, chk.pack_id, chk.pack_version
            )),
        );
        finding.insert("target".to_owned(), JsonValue::Object(target));
        finding.insert(
            "related-observations".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(related_obs)]),
        );
        finding.insert(
            "props".to_owned(),
            JsonValue::Array(vec![
                oscal_prop("pack-id", chk.pack_id.clone()),
                oscal_prop("record-id", chk.record_id.clone()),
                oscal_prop(
                    "evaluation-status",
                    chk.status.evaluation_detail().to_owned(),
                ),
            ]),
        );
        findings.push(JsonValue::Object(finding));
    }

    let control_selections: Vec<JsonValue> = reviewed_controls_by_framework
        .into_iter()
        .map(|((framework, framework_version), control_ids)| {
            let include_controls: Vec<JsonValue> = control_ids
                .into_iter()
                .map(|cid| {
                    let mut c = BTreeMap::new();
                    c.insert("control-id".to_owned(), JsonValue::String(cid));
                    JsonValue::Object(c)
                })
                .collect();
            let mut selection = BTreeMap::new();
            selection.insert(
                "description".to_owned(),
                JsonValue::String(format!(
                    "Controls evaluated by Munio compliance checks for {framework} {framework_version}."
                )),
            );
            selection.insert(
                "props".to_owned(),
                JsonValue::Array(vec![
                    oscal_prop("framework", framework),
                    oscal_prop("framework-version", framework_version),
                ]),
            );
            selection.insert(
                "include-controls".to_owned(),
                JsonValue::Array(include_controls),
            );
            JsonValue::Object(selection)
        })
        .collect();
    let mut reviewed_controls = BTreeMap::new();
    reviewed_controls.insert(
        "control-selections".to_owned(),
        JsonValue::Array(control_selections),
    );

    let inventory_items: Vec<JsonValue> = inventory_items_by_uuid
        .into_iter()
        .map(|(subject_uuid, asset_id)| {
            let mut item = BTreeMap::new();
            item.insert("uuid".to_owned(), JsonValue::String(subject_uuid));
            item.insert(
                "description".to_owned(),
                JsonValue::String(format!(
                    "Managed asset {asset_id} evaluated under tenant {}.",
                    tenant_id.as_str()
                )),
            );
            item.insert(
                "props".to_owned(),
                JsonValue::Array(vec![
                    oscal_prop("asset-id", asset_id),
                    oscal_prop("tenant-id", tenant_id.as_str().to_owned()),
                ]),
            );
            JsonValue::Object(item)
        })
        .collect();

    let mut objectives_and_methods: Vec<JsonValue> =
        Vec::with_capacity(objectives_by_pack_check.len());
    for ((pack_id, check_id), (objective_id, mapped_controls)) in objectives_by_pack_check {
        let Some((primary_control_id, primary_framework, primary_framework_version)) =
            mapped_controls.iter().next()
        else {
            continue;
        };
        let mut objective_part = BTreeMap::new();
        objective_part.insert("id".to_owned(), JsonValue::String(objective_id));
        objective_part.insert(
            "name".to_owned(),
            JsonValue::String("assessment-objective".to_owned()),
        );
        objective_part.insert(
            "prose".to_owned(),
            JsonValue::String(format!(
                "Local assessment objective for pack {pack_id} compliance check {check_id} mapped to {primary_framework} {primary_framework_version} {primary_control_id}."
            )),
        );

        let mut props = vec![
            oscal_prop("pack-id", pack_id.clone()),
            oscal_prop("check-id", check_id.clone()),
            oscal_prop("framework", primary_framework.clone()),
            oscal_prop("framework-version", primary_framework_version.clone()),
        ];
        for (control_id, framework, framework_version) in &mapped_controls {
            props.push(oscal_prop(
                "mapped-control",
                format!("{framework}/{framework_version}/{control_id}"),
            ));
        }

        let mut local_objective = BTreeMap::new();
        local_objective.insert(
            "control-id".to_owned(),
            JsonValue::String(primary_control_id.clone()),
        );
        local_objective.insert(
            "description".to_owned(),
            JsonValue::String(format!(
                "Assessment objective definition for pack {pack_id} check {check_id}."
            )),
        );
        local_objective.insert("props".to_owned(), JsonValue::Array(props));
        local_objective.insert(
            "parts".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(objective_part)]),
        );
        objectives_and_methods.push(JsonValue::Object(local_objective));
    }

    // Bind all document-level OSCAL UUIDs to both caller export_id and canonical content digest
    // so identical inputs stay deterministic while content mutations under a reused export_id
    // never alias document, result, or back-matter identities.
    let export_content_digest_hex = compute_export_content_digest_hex(
        &tenant_id,
        &generated_at_canonical,
        &check_content_digests,
    )?;
    let ar_uuid = derive_oscal_uuid(
        "assessment-results",
        &[export_id, tenant_id.as_str(), &export_content_digest_hex],
    )?;

    // Build companion NIST OSCAL 1.2.3 `assessment-plan` document referenced by `import-ap`.
    let ap_uuid = derive_oscal_uuid(
        "assessment-plan",
        &[export_id, tenant_id.as_str(), &export_content_digest_hex],
    )?;
    let ssp_res_uuid = derive_oscal_uuid(
        "ssp-resource",
        &[export_id, tenant_id.as_str(), &export_content_digest_hex],
    )?;
    let mut ap_metadata = BTreeMap::new();
    ap_metadata.insert(
        "title".to_owned(),
        JsonValue::String("Munio Compliance Assessment Plan".to_owned()),
    );
    ap_metadata.insert(
        "last-modified".to_owned(),
        JsonValue::String(generated_at_canonical.clone()),
    );
    ap_metadata.insert(
        "version".to_owned(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_owned()),
    );
    ap_metadata.insert(
        "oscal-version".to_owned(),
        JsonValue::String(OSCAL_VERSION.to_owned()),
    );
    ap_metadata.insert(
        "props".to_owned(),
        JsonValue::Array(vec![
            oscal_prop("tenant-id", tenant_id.as_str().to_owned()),
            oscal_prop("assessment-results-uuid", ar_uuid.clone()),
        ]),
    );

    let mut import_ssp = BTreeMap::new();
    import_ssp.insert(
        "href".to_owned(),
        JsonValue::String(format!("#{ssp_res_uuid}")),
    );

    let mut ap_local_defs = BTreeMap::new();
    ap_local_defs.insert(
        "inventory-items".to_owned(),
        JsonValue::Array(inventory_items.clone()),
    );
    ap_local_defs.insert(
        "objectives-and-methods".to_owned(),
        JsonValue::Array(objectives_and_methods.clone()),
    );

    let mut ssp_rlink = BTreeMap::new();
    ssp_rlink.insert(
        "href".to_owned(),
        JsonValue::String(format!(
            "urn:munio:system-scope:{}:{ar_uuid}",
            tenant_id.as_str()
        )),
    );
    ssp_rlink.insert(
        "media-type".to_owned(),
        JsonValue::String("application/oscal+json".to_owned()),
    );
    let mut ssp_resource = BTreeMap::new();
    ssp_resource.insert("uuid".to_owned(), JsonValue::String(ssp_res_uuid));
    ssp_resource.insert(
        "title".to_owned(),
        JsonValue::String("Munio Tenant System Scope Reference".to_owned()),
    );
    ssp_resource.insert(
        "description".to_owned(),
        JsonValue::String(format!(
            "Logical system security plan scope reference for tenant {} ({ar_uuid}).",
            tenant_id.as_str()
        )),
    );
    ssp_resource.insert(
        "props".to_owned(),
        JsonValue::Array(vec![
            oscal_prop("tenant-id", tenant_id.as_str().to_owned()),
            oscal_prop("assessment-results-uuid", ar_uuid.clone()),
        ]),
    );
    ssp_resource.insert(
        "rlinks".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(ssp_rlink)]),
    );
    let mut ap_back_matter = BTreeMap::new();
    ap_back_matter.insert(
        "resources".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(ssp_resource)]),
    );

    let mut ap = BTreeMap::new();
    ap.insert("uuid".to_owned(), JsonValue::String(ap_uuid.clone()));
    ap.insert("metadata".to_owned(), JsonValue::Object(ap_metadata));
    ap.insert("import-ssp".to_owned(), JsonValue::Object(import_ssp));
    ap.insert(
        "local-definitions".to_owned(),
        JsonValue::Object(ap_local_defs),
    );
    ap.insert(
        "reviewed-controls".to_owned(),
        JsonValue::Object(reviewed_controls.clone()),
    );
    ap.insert("back-matter".to_owned(), JsonValue::Object(ap_back_matter));

    let mut ap_root = BTreeMap::new();
    ap_root.insert("assessment-plan".to_owned(), JsonValue::Object(ap));
    let ap_doc = JsonValue::Object(ap_root);
    let assessment_plan_canonical_json = canonicalize_oscal_document(&ap_doc)?;
    let assessment_plan_digest = try_sha256_domain(
        DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG,
        assessment_plan_canonical_json.as_bytes(),
    )
    .map_err(PolicyError::Digest)?;
    let ap_raw_sha256_hex =
        try_sha256(assessment_plan_canonical_json.as_bytes()).map_err(PolicyError::Digest)?;

    // Build `assessment-results` referencing the companion `assessment-plan` via `back-matter`.
    let ap_res_uuid = derive_oscal_uuid(
        "ap-resource",
        &[export_id, tenant_id.as_str(), &export_content_digest_hex],
    )?;
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "title".to_owned(),
        JsonValue::String("Munio Compliance Assessment Results".to_owned()),
    );
    metadata.insert(
        "last-modified".to_owned(),
        JsonValue::String(generated_at_canonical.clone()),
    );
    metadata.insert(
        "version".to_owned(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_owned()),
    );
    metadata.insert(
        "oscal-version".to_owned(),
        JsonValue::String(OSCAL_VERSION.to_owned()),
    );
    metadata.insert(
        "props".to_owned(),
        JsonValue::Array(vec![
            oscal_prop("tenant-id", tenant_id.as_str().to_owned()),
            oscal_prop("export-request-id", export_id.to_owned()),
        ]),
    );

    let mut import_ap = BTreeMap::new();
    import_ap.insert(
        "href".to_owned(),
        JsonValue::String(format!("#{ap_res_uuid}")),
    );

    let mut ar_local_defs = BTreeMap::new();
    ar_local_defs.insert(
        "objectives-and-methods".to_owned(),
        JsonValue::Array(objectives_and_methods),
    );

    let mut result_local_defs = BTreeMap::new();
    result_local_defs.insert(
        "inventory-items".to_owned(),
        JsonValue::Array(inventory_items),
    );

    let result_uuid = derive_oscal_uuid(
        "result",
        &[export_id, tenant_id.as_str(), &export_content_digest_hex],
    )?;
    let mut result_entry = BTreeMap::new();
    result_entry.insert("uuid".to_owned(), JsonValue::String(result_uuid));
    result_entry.insert(
        "title".to_owned(),
        JsonValue::String("Munio Tenant Compliance Assessment Result".to_owned()),
    );
    result_entry.insert(
        "description".to_owned(),
        JsonValue::String(format!(
            "Deterministic compliance assessment results for tenant {}.",
            tenant_id.as_str()
        )),
    );
    result_entry.insert(
        "start".to_owned(),
        JsonValue::String(generated_at_canonical),
    );
    result_entry.insert(
        "props".to_owned(),
        JsonValue::Array(vec![oscal_prop("tenant-id", tenant_id.as_str().to_owned())]),
    );
    result_entry.insert(
        "local-definitions".to_owned(),
        JsonValue::Object(result_local_defs),
    );
    result_entry.insert(
        "reviewed-controls".to_owned(),
        JsonValue::Object(reviewed_controls),
    );
    result_entry.insert("observations".to_owned(), JsonValue::Array(observations));
    result_entry.insert("findings".to_owned(), JsonValue::Array(findings));

    let mut ap_hash = BTreeMap::new();
    ap_hash.insert(
        "algorithm".to_owned(),
        JsonValue::String("SHA-256".to_owned()),
    );
    ap_hash.insert(
        "value".to_owned(),
        JsonValue::String(ap_raw_sha256_hex.to_hex()),
    );
    let mut ap_rlink = BTreeMap::new();
    ap_rlink.insert(
        "href".to_owned(),
        JsonValue::String("assessment-plan.json".to_owned()),
    );
    ap_rlink.insert(
        "media-type".to_owned(),
        JsonValue::String("application/oscal+json".to_owned()),
    );
    ap_rlink.insert(
        "hashes".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(ap_hash)]),
    );
    let mut ap_resource = BTreeMap::new();
    ap_resource.insert("uuid".to_owned(), JsonValue::String(ap_res_uuid));
    ap_resource.insert(
        "title".to_owned(),
        JsonValue::String("Munio Compliance Assessment Plan".to_owned()),
    );
    ap_resource.insert(
        "description".to_owned(),
        JsonValue::String(format!(
            "Companion NIST OSCAL 1.2.3 assessment-plan ({ap_uuid}) for tenant {} export {export_id}.",
            tenant_id.as_str()
        )),
    );
    ap_resource.insert(
        "props".to_owned(),
        JsonValue::Array(vec![
            oscal_prop("assessment-plan-uuid", ap_uuid),
            oscal_prop("tenant-id", tenant_id.as_str().to_owned()),
        ]),
    );
    ap_resource.insert(
        "rlinks".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(ap_rlink)]),
    );
    let mut ar_back_matter = BTreeMap::new();
    ar_back_matter.insert(
        "resources".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(ap_resource)]),
    );

    let mut ar = BTreeMap::new();
    ar.insert("uuid".to_owned(), JsonValue::String(ar_uuid));
    ar.insert("metadata".to_owned(), JsonValue::Object(metadata));
    ar.insert("import-ap".to_owned(), JsonValue::Object(import_ap));
    ar.insert(
        "local-definitions".to_owned(),
        JsonValue::Object(ar_local_defs),
    );
    ar.insert(
        "results".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(result_entry)]),
    );
    ar.insert("back-matter".to_owned(), JsonValue::Object(ar_back_matter));

    let mut root = BTreeMap::new();
    root.insert("assessment-results".to_owned(), JsonValue::Object(ar));

    let ar_doc = JsonValue::Object(root);
    let canonical_json = canonicalize_oscal_document(&ar_doc)?;
    let digest = try_sha256_domain(
        DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
        canonical_json.as_bytes(),
    )
    .map_err(PolicyError::Digest)?;
    Ok(OscalExportBundle {
        canonical_json,
        digest,
        assessment_plan_canonical_json,
        assessment_plan_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use munio_contracts::mcj1;
    use munio_crypto::digest::{DigestError, try_sha256};
    use munio_evidence::verifier::{
        EvidenceError, PinnedSignaturePolicy, PinnedSignerKey, SignatureContext, SignatureEnvelope,
        SignaturePolicyError, SignatureVerificationBackend, SignatureVerificationState,
        evidence_outer_signing_payload, status_from_status_id, validate_evidence_schema_bytes,
        verify_evidence_authenticated,
    };

    struct AllowAllRevocationChecker;

    impl DistributionRightsRevocationChecker for AllowAllRevocationChecker {
        fn verify_not_revoked(
            &self,
            _rights_record_id: &str,
            _pack_id: &str,
            _tenant_id: Option<&TenantId>,
            _reviewed_by: &PrincipalId,
            _now_epoch_seconds: u64,
        ) -> Result<(), PolicyError> {
            Ok(())
        }
    }

    struct KeyedLegalHoldSnapshotVerifier {
        authorized_attester: PrincipalId,
        secret: &'static [u8],
    }

    impl KeyedLegalHoldSnapshotVerifier {
        fn new(authorized_attester: PrincipalId) -> Self {
            Self {
                authorized_attester,
                secret: b"munio-policy-test-legal-hold-snapshot-key-v1",
            }
        }

        fn sign(&self, snapshot: &LegalHoldSnapshot) -> Result<Vec<u8>, PolicyError> {
            let digest = snapshot.canonical_payload_digest()?;
            let mut input = Vec::with_capacity(
                self.secret.len() + snapshot.attested_by.as_str().len() + digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(snapshot.attested_by.as_str().as_bytes());
            input.extend_from_slice(digest.as_bytes());
            try_sha256(&input)
                .map(|d| d.as_bytes().to_vec())
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))
        }
    }

    impl LegalHoldSnapshotVerifier for KeyedLegalHoldSnapshotVerifier {
        fn verify_legal_hold_snapshot(
            &self,
            snapshot: &LegalHoldSnapshot,
            payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            let recomputed = snapshot.canonical_payload_digest()?;
            if recomputed != *payload_digest {
                return Err(PolicyError::ComplianceAdmissionDenied(
                    "legal hold snapshot payload digest mismatch".to_owned(),
                ));
            }
            if snapshot.attested_by != self.authorized_attester {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "unauthorized legal hold snapshot attester `{}`",
                    snapshot.attested_by
                )));
            }
            let mut input = Vec::with_capacity(
                self.secret.len()
                    + snapshot.attested_by.as_str().len()
                    + payload_digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(snapshot.attested_by.as_str().as_bytes());
            input.extend_from_slice(payload_digest.as_bytes());
            let expected = try_sha256(&input)
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))?;
            if snapshot.signature_bytes != expected.as_bytes() {
                return Err(PolicyError::ComplianceAdmissionDenied(
                    "legal hold snapshot signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    struct KeyedRetentionProvenanceVerifier {
        authorized_attester: PrincipalId,
        secret: &'static [u8],
    }

    impl KeyedRetentionProvenanceVerifier {
        fn new(authorized_attester: PrincipalId) -> Self {
            Self {
                authorized_attester,
                secret: b"munio-policy-test-retention-provenance-key-v1",
            }
        }

        fn sign(&self, snapshot: &RetentionProvenanceSnapshot) -> Result<Vec<u8>, PolicyError> {
            let digest = snapshot.canonical_payload_digest()?;
            let mut input = Vec::with_capacity(
                self.secret.len() + snapshot.attested_by.as_str().len() + digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(snapshot.attested_by.as_str().as_bytes());
            input.extend_from_slice(digest.as_bytes());
            try_sha256(&input)
                .map(|d| d.as_bytes().to_vec())
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))
        }
    }

    impl RetentionProvenanceVerifier for KeyedRetentionProvenanceVerifier {
        fn verify_retention_provenance(
            &self,
            snapshot: &RetentionProvenanceSnapshot,
            payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if snapshot.attested_by != self.authorized_attester {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "unauthorized retention provenance attester `{}`",
                    snapshot.attested_by
                )));
            }
            let mut input = Vec::with_capacity(
                self.secret.len()
                    + snapshot.attested_by.as_str().len()
                    + payload_digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(snapshot.attested_by.as_str().as_bytes());
            input.extend_from_slice(payload_digest.as_bytes());
            let expected = try_sha256(&input)
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))?;
            if snapshot.signature_bytes != expected.as_bytes() {
                return Err(PolicyError::ComplianceAdmissionDenied(
                    "retention provenance signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    fn verified_retention_provenance(
        tenant_id: TenantId,
        subject_id: &str,
        obligations: Vec<RetentionObligation>,
        record_age_days: u32,
    ) -> Result<VerifiedRetentionProvenance, Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let verifier = KeyedRetentionProvenanceVerifier::new(attester.clone());
        let age_secs = u64::from(record_age_days).saturating_mul(86_400);
        let created_at = TEST_NOW_EPOCH.saturating_sub(age_secs).max(1);
        let mut snapshot = RetentionProvenanceSnapshot {
            snapshot_id: "rp-snap-test-01".to_owned(),
            tenant_id,
            subject_id: subject_id.to_owned(),
            generation: 1,
            attested_by: attester,
            record_created_at_epoch_seconds: created_at,
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 60,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            obligations,
            signature_bytes: Vec::new(),
        };
        snapshot.signature_bytes = verifier.sign(&snapshot)?;
        Ok(verify_retention_provenance(
            &snapshot,
            &verifier,
            TEST_NOW_EPOCH,
        )?)
    }

    fn retention_authority_with_snapshot(
        snapshot: &VerifiedRetentionProvenance,
    ) -> Result<InMemoryRetentionProvenanceAuthority, Box<dyn std::error::Error>> {
        let mut authority = InMemoryRetentionProvenanceAuthority::new();
        authority.commit_verified_snapshot(snapshot)?;
        Ok(authority)
    }

    fn authority_with_snapshot(
        snapshot: &VerifiedLegalHoldSnapshot,
    ) -> Result<InMemoryLegalHoldAuthority, Box<dyn std::error::Error>> {
        let mut authority = InMemoryLegalHoldAuthority::new();
        authority.commit_verified_snapshot(snapshot)?;
        Ok(authority)
    }

    fn verified_hold_snapshot(
        tenant_id: TenantId,
        subject_id: &str,
        holds: Vec<LegalHold>,
    ) -> Result<VerifiedLegalHoldSnapshot, Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let verifier = KeyedLegalHoldSnapshotVerifier::new(attester.clone());
        let mut snapshot = LegalHoldSnapshot {
            snapshot_id: "lh-snap-test-01".to_owned(),
            tenant_id,
            subject_id: subject_id.to_owned(),
            generation: 1,
            attested_by: attester,
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 60,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            holds,
            signature_bytes: Vec::new(),
        };
        snapshot.signature_bytes = verifier.sign(&snapshot)?;
        Ok(verify_legal_hold_snapshot(
            &snapshot,
            &verifier,
            TEST_NOW_EPOCH,
        )?)
    }

    struct KeyedRightsVerifier {
        authorized_reviewer: PrincipalId,
        secret: &'static [u8],
    }

    impl KeyedRightsVerifier {
        fn new(authorized_reviewer: PrincipalId) -> Self {
            Self {
                authorized_reviewer,
                secret: b"munio-policy-test-rights-key-v1",
            }
        }

        fn sign(&self, record: &DistributionRightsRecord) -> Result<Vec<u8>, PolicyError> {
            let digest = record.canonical_payload_digest()?;
            let mut input = Vec::with_capacity(
                self.secret.len() + record.reviewed_by.as_str().len() + digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(record.reviewed_by.as_str().as_bytes());
            input.extend_from_slice(digest.as_bytes());
            try_sha256(&input)
                .map(|d| d.as_bytes().to_vec())
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))
        }
    }

    impl DistributionRightsVerifier for KeyedRightsVerifier {
        fn verify_rights_signature(
            &self,
            record: &DistributionRightsRecord,
            payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if record.reviewed_by != self.authorized_reviewer {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "unauthorized rights reviewer `{}`",
                    record.reviewed_by
                )));
            }
            let mut input = Vec::with_capacity(
                self.secret.len()
                    + record.reviewed_by.as_str().len()
                    + payload_digest.as_bytes().len(),
            );
            input.extend_from_slice(self.secret);
            input.extend_from_slice(record.reviewed_by.as_str().as_bytes());
            input.extend_from_slice(payload_digest.as_bytes());
            let expected = try_sha256(&input)
                .map_err(|err| PolicyError::ComplianceAdmissionDenied(err.to_string()))?;
            if record.signature_bytes != expected.as_bytes() {
                return Err(PolicyError::ComplianceAdmissionDenied(
                    "distribution rights record signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    struct KeyedEvidenceBackend;

    impl KeyedEvidenceBackend {
        fn sign_payload(public_key: &[u8], signing_payload: &[u8]) -> Result<Vec<u8>, DigestError> {
            let mut msg = Vec::with_capacity(public_key.len() + signing_payload.len());
            msg.extend_from_slice(public_key);
            msg.extend_from_slice(signing_payload);
            Ok(try_sha256(&msg)?.as_bytes().to_vec())
        }
    }

    impl SignatureVerificationBackend for KeyedEvidenceBackend {
        fn validate_public_key(&self, _key: &PinnedSignerKey) -> Result<(), SignaturePolicyError> {
            Ok(())
        }

        fn verify(
            &self,
            context: SignatureContext,
            signing_payload: &[u8],
            _signature: &SignatureEnvelope,
            inline_signature_bytes: Option<&[u8]>,
            pinned: &PinnedSignerKey,
        ) -> Result<(), EvidenceError> {
            let Some(raw_sig) = inline_signature_bytes else {
                return Err(EvidenceError::SignatureVerificationFailed { context });
            };
            let expected = Self::sign_payload(pinned.public_key(), signing_payload)
                .map_err(|_| EvidenceError::SignatureVerificationFailed { context })?;
            if raw_sig == expected.as_slice() {
                Ok(())
            } else {
                Err(EvidenceError::SignatureVerificationFailed { context })
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder for rights records"
    )]
    fn signed_rights_with(
        verifier: &KeyedRightsVerifier,
        record_id: &str,
        tenant_id: Option<TenantId>,
        pack_id: &str,
        framework_version: &str,
        distribution_mode: DistributionMode,
        license_basis: &str,
        reviewed_by: PrincipalId,
        issued_at_epoch_seconds: u64,
        expires_at_epoch_seconds: Option<u64>,
        third_party_prose_redistributable: bool,
        control_manifest_digest: Sha256Digest,
    ) -> Result<DistributionRightsRecord, PolicyError> {
        let mut rec = DistributionRightsRecord {
            record_id: record_id.to_owned(),
            tenant_id,
            pack_id: pack_id.to_owned(),
            framework_version: framework_version.to_owned(),
            distribution_mode,
            license_basis: license_basis.to_owned(),
            reviewed_by,
            issued_at_epoch_seconds,
            expires_at_epoch_seconds,
            third_party_prose_redistributable,
            control_manifest_digest,
            signature_bytes: Vec::new(),
        };
        rec.signature_bytes = verifier.sign(&rec)?;
        Ok(rec)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder for rights records over custom controls"
    )]
    fn signed_rights_for_controls(
        verifier: &KeyedRightsVerifier,
        record_id: &str,
        pack_id: &str,
        license_basis: &str,
        reviewed_by: PrincipalId,
        expires_at_epoch_seconds: Option<u64>,
        third_party_prose_redistributable: bool,
        pack_controls: &[PackControlContent<'_>],
    ) -> Result<DistributionRightsRecord, PolicyError> {
        let (framework_version, distribution_mode) = lookup_compliance_pack(pack_id)
            .map_or(("1.0", DistributionMode::BuiltInReferenceMapping), |spec| {
                (spec.framework_version, spec.distribution_mode)
            });
        let manifest_digest =
            compute_pack_control_manifest_digest(pack_id, framework_version, pack_controls)?;
        signed_rights_with(
            verifier,
            record_id,
            None,
            pack_id,
            framework_version,
            distribution_mode,
            license_basis,
            reviewed_by,
            TEST_ISSUED_EPOCH,
            expires_at_epoch_seconds,
            third_party_prose_redistributable,
            manifest_digest,
        )
    }

    fn signed_rights(
        verifier: &KeyedRightsVerifier,
        record_id: &str,
        pack_id: &str,
        license_basis: &str,
        reviewed_by: PrincipalId,
        expires_at_epoch_seconds: Option<u64>,
        third_party_prose_redistributable: bool,
    ) -> Result<DistributionRightsRecord, PolicyError> {
        signed_rights_for_controls(
            verifier,
            record_id,
            pack_id,
            license_basis,
            reviewed_by,
            expires_at_epoch_seconds,
            third_party_prose_redistributable,
            &ID_ONLY_CONTROLS,
        )
    }

    const ID_ONLY_CONTROLS: [PackControlContent<'static>; 4] = [
        PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        },
        PackControlContent {
            control_id: "HDS-01",
            verbatim_third_party_prose: None,
        },
        PackControlContent {
            control_id: "CTRL-01",
            verbatim_third_party_prose: None,
        },
        PackControlContent {
            control_id: "ANSSI-TLS-01",
            verbatim_third_party_prose: None,
        },
    ];

    const PROSE_CONTROLS: [PackControlContent<'static>; 1] = [PackControlContent {
        control_id: "HDS-2.0-ENC-01",
        verbatim_third_party_prose: Some("Verbatim copyrighted third-party benchmark prose."),
    }];

    const EXPORT_UUID_1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const EXPORT_UUID_2: &str = "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb";
    const EXPORT_UUID_3: &str = "cccccccc-cccc-5ccc-accc-cccccccccccc";
    const EXPORT_UUID_ALL: &str = "dddddddd-dddd-4ddd-bddd-dddddddddddd";
    const TEST_ISSUED_EPOCH: u64 = 1_790_000_000;
    const TEST_NOW_EPOCH: u64 = 1_797_400_000;
    const TEST_EXPIRY_EPOCH: u64 = 1_820_000_000;

    fn require_json_obj<'a>(
        map: &'a BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<&'a BTreeMap<String, JsonValue>, Box<dyn std::error::Error>> {
        match map.get(key) {
            Some(JsonValue::Object(obj)) => Ok(obj),
            other => Err(format!("expected JSON object at `{key}`, found {other:?}").into()),
        }
    }

    fn require_json_arr<'a>(
        map: &'a BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<&'a [JsonValue], Box<dyn std::error::Error>> {
        match map.get(key) {
            Some(JsonValue::Array(arr)) => Ok(arr.as_slice()),
            other => Err(format!("expected JSON array at `{key}`, found {other:?}").into()),
        }
    }

    fn require_json_str<'a>(
        map: &'a BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<&'a str, Box<dyn std::error::Error>> {
        match map.get(key) {
            Some(JsonValue::String(s)) => Ok(s.as_str()),
            other => Err(format!("expected JSON string at `{key}`, found {other:?}").into()),
        }
    }

    fn validate_oscal_props(
        props: &[JsonValue],
        expected_names: &[&str],
    ) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
        let mut by_name = BTreeMap::new();
        for item in props {
            let JsonValue::Object(obj) = item else {
                return Err("OSCAL prop entry must be a JSON object".into());
            };
            let name = require_json_str(obj, "name")?;
            let ns = require_json_str(obj, "ns")?;
            let value = require_json_str(obj, "value")?;
            assert_eq!(ns, MUNIO_OSCAL_NS);
            assert!(!value.is_empty());
            by_name.insert(name.to_owned(), value.to_owned());
        }
        for req in expected_names {
            assert!(
                by_name.contains_key(*req),
                "missing required namespaced OSCAL prop `{req}`"
            );
        }
        Ok(by_name)
    }

    /// Self-contained structural and referential-integrity validator enforcing NIST OSCAL 1.2.3
    /// `assessment-results` and companion `assessment-plan` schema constraints.
    fn assert_valid_oscal_1_2_bundle(
        bundle: &OscalExportBundle,
        expected_export_id: &str,
        expected_check_count: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parsed = mcj1::parse(&bundle.canonical_json)?;
        let JsonValue::Object(root) = parsed else {
            return Err("OSCAL root must be a JSON object".into());
        };
        assert_eq!(root.len(), 1);
        let ar = require_json_obj(&root, "assessment-results")?;
        let ar_uuid = require_json_str(ar, "uuid")?;
        assert!(is_valid_oscal_uuid(ar_uuid));

        let metadata = require_json_obj(ar, "metadata")?;
        assert!(!require_json_str(metadata, "title")?.is_empty());
        assert!(parse_rfc3339_utc_instant(require_json_str(metadata, "last-modified")?).is_some());
        assert_eq!(
            require_json_str(metadata, "version")?,
            EVIDENCE_SCHEMA_VERSION
        );
        assert_eq!(require_json_str(metadata, "oscal-version")?, OSCAL_VERSION);
        let meta_props = validate_oscal_props(
            require_json_arr(metadata, "props")?,
            &["tenant-id", "export-request-id"],
        )?;
        assert_eq!(
            meta_props.get("export-request-id").map(String::as_str),
            Some(expected_export_id)
        );

        let import_ap = require_json_obj(ar, "import-ap")?;
        let import_ap_href = require_json_str(import_ap, "href")?;
        let Some(ap_res_ref_uuid) = import_ap_href.strip_prefix('#') else {
            return Err("import-ap.href must reference a back-matter resource fragment".into());
        };
        assert!(is_valid_oscal_uuid(ap_res_ref_uuid));

        let ar_local_defs = require_json_obj(ar, "local-definitions")?;
        let objectives = require_json_arr(ar_local_defs, "objectives-and-methods")?;
        assert!(!objectives.is_empty());
        let mut defined_objective_ids = BTreeSet::new();
        for obj_item in objectives {
            let JsonValue::Object(obj) = obj_item else {
                return Err("objectives-and-methods entry must be an object".into());
            };
            assert!(is_oscal_token(require_json_str(obj, "control-id")?));
            assert!(!require_json_str(obj, "description")?.is_empty());
            let _ = validate_oscal_props(
                require_json_arr(obj, "props")?,
                &[
                    "pack-id",
                    "check-id",
                    "framework",
                    "framework-version",
                    "mapped-control",
                ],
            )?;
            let parts = require_json_arr(obj, "parts")?;
            assert_eq!(parts.len(), 1);
            let JsonValue::Object(part0) = &parts[0] else {
                return Err("objective part must be an object".into());
            };
            let part_id = require_json_str(part0, "id")?;
            assert!(is_oscal_token(part_id));
            assert_eq!(require_json_str(part0, "name")?, "assessment-objective");
            assert!(!require_json_str(part0, "prose")?.is_empty());
            assert!(
                defined_objective_ids.insert(part_id.to_owned()),
                "objective part.id `{part_id}` must be unique"
            );
        }

        let results = require_json_arr(ar, "results")?;
        assert_eq!(results.len(), 1);
        let JsonValue::Object(res) = &results[0] else {
            return Err("result entry must be an object".into());
        };
        assert!(!res.contains_key("tenant-id"));
        assert!(is_valid_oscal_uuid(require_json_str(res, "uuid")?));
        assert!(!require_json_str(res, "title")?.is_empty());
        assert!(!require_json_str(res, "description")?.is_empty());
        assert!(parse_rfc3339_utc_instant(require_json_str(res, "start")?).is_some());
        let _ = validate_oscal_props(require_json_arr(res, "props")?, &["tenant-id"])?;

        let res_local_defs = require_json_obj(res, "local-definitions")?;
        let inv_items = require_json_arr(res_local_defs, "inventory-items")?;
        assert!(!inv_items.is_empty());
        let mut defined_inventory_uuids = BTreeSet::new();
        for inv_item in inv_items {
            let JsonValue::Object(inv) = inv_item else {
                return Err("inventory-item entry must be an object".into());
            };
            let inv_uuid = require_json_str(inv, "uuid")?;
            assert!(is_valid_oscal_uuid(inv_uuid));
            assert!(defined_inventory_uuids.insert(inv_uuid.to_owned()));
            assert!(!require_json_str(inv, "description")?.is_empty());
            let _ =
                validate_oscal_props(require_json_arr(inv, "props")?, &["asset-id", "tenant-id"])?;
        }

        let reviewed = require_json_obj(res, "reviewed-controls")?;
        let selections = require_json_arr(reviewed, "control-selections")?;
        assert!(!selections.is_empty());
        for sel_item in selections {
            let JsonValue::Object(sel) = sel_item else {
                return Err("control-selection entry must be an object".into());
            };
            assert!(!require_json_str(sel, "description")?.is_empty());
            let _ = validate_oscal_props(
                require_json_arr(sel, "props")?,
                &["framework", "framework-version"],
            )?;
            let included = require_json_arr(sel, "include-controls")?;
            assert!(!included.is_empty());
            for inc in included {
                let JsonValue::Object(inc_obj) = inc else {
                    return Err("include-controls entry must be an object".into());
                };
                let cid = require_json_str(inc_obj, "control-id")?;
                assert!(
                    is_oscal_token(cid),
                    "control-id `{cid}` must satisfy OSCAL token syntax"
                );
            }
        }

        let observations = require_json_arr(res, "observations")?;
        assert_eq!(observations.len(), expected_check_count);
        let mut obs_uuids = BTreeSet::new();
        for item in observations {
            let JsonValue::Object(obs) = item else {
                return Err("observation entry must be an object".into());
            };
            assert!(!obs.contains_key("subject_asset"));
            let obs_uuid = require_json_str(obs, "uuid")?;
            assert!(is_valid_oscal_uuid(obs_uuid));
            assert!(obs_uuids.insert(obs_uuid.to_owned()));
            assert!(!require_json_str(obs, "title")?.is_empty());
            assert!(!require_json_str(obs, "description")?.is_empty());
            assert!(parse_rfc3339_utc_instant(require_json_str(obs, "collected")?).is_some());
            let methods = require_json_arr(obs, "methods")?;
            assert_eq!(methods, &[JsonValue::String("EXAMINE".to_owned())]);
            let subjects = require_json_arr(obs, "subjects")?;
            assert_eq!(subjects.len(), 1);
            let JsonValue::Object(subj) = &subjects[0] else {
                return Err("subject entry must be an object".into());
            };
            let subj_uuid = require_json_str(subj, "subject-uuid")?;
            assert!(is_valid_oscal_uuid(subj_uuid));
            assert!(
                defined_inventory_uuids.contains(subj_uuid),
                "subject-uuid `{subj_uuid}` must resolve to result.local-definitions.inventory-items"
            );
            assert_eq!(require_json_str(subj, "type")?, "inventory-item");
            assert!(!require_json_str(subj, "title")?.is_empty());
            let _ = validate_oscal_props(
                require_json_arr(obs, "props")?,
                &[
                    "record-id",
                    "asset-id",
                    "pack-id",
                    "pack-version",
                    "policy-revision-digest",
                    "evaluation-status",
                ],
            )?;
        }

        let findings = require_json_arr(res, "findings")?;
        assert_eq!(findings.len(), expected_check_count);
        for item in findings {
            let JsonValue::Object(finding) = item else {
                return Err("finding entry must be an object".into());
            };
            assert!(!finding.contains_key("pack-id"));
            assert!(!finding.contains_key("links"));
            assert!(is_valid_oscal_uuid(require_json_str(finding, "uuid")?));
            assert!(!require_json_str(finding, "title")?.is_empty());
            assert!(!require_json_str(finding, "description")?.is_empty());

            let target = require_json_obj(finding, "target")?;
            assert_eq!(require_json_str(target, "type")?, "objective-id");
            let target_id = require_json_str(target, "target-id")?;
            assert!(
                is_oscal_token(target_id),
                "target-id `{target_id}` must satisfy OSCAL token syntax"
            );
            assert!(
                defined_objective_ids.contains(target_id),
                "finding target-id `{target_id}` must resolve to local-definitions.objectives-and-methods"
            );
            let status = require_json_obj(target, "status")?;
            let state = require_json_str(status, "state")?;
            assert!(
                matches!(state, "satisfied" | "not-satisfied"),
                "OSCAL 1.2.3 status.state must be satisfied or not-satisfied, got `{state}`"
            );
            let reason = require_json_str(status, "reason")?;
            assert!(matches!(reason, "pass" | "fail" | "other"));

            let related_observations = require_json_arr(finding, "related-observations")?;
            assert_eq!(related_observations.len(), 1);
            let JsonValue::Object(rel0) = &related_observations[0] else {
                return Err("finding related-observations entry must be an object".into());
            };
            assert_eq!(rel0.len(), 1);
            let linked_uuid = require_json_str(rel0, "observation-uuid")?;
            assert!(obs_uuids.contains(linked_uuid));

            validate_oscal_props(
                require_json_arr(finding, "props")?,
                &["pack-id", "record-id", "evaluation-status"],
            )?;
        }

        // Verify assessment-results back-matter resource resolves import-ap and pins the SHA-256
        // digest of the companion assessment-plan JSON.
        let ar_bm = require_json_obj(ar, "back-matter")?;
        let ar_resources = require_json_arr(ar_bm, "resources")?;
        assert_eq!(ar_resources.len(), 1);
        let JsonValue::Object(ap_res) = &ar_resources[0] else {
            return Err("back-matter resource must be an object".into());
        };
        assert_eq!(require_json_str(ap_res, "uuid")?, ap_res_ref_uuid);
        let ap_res_props = validate_oscal_props(
            require_json_arr(ap_res, "props")?,
            &["assessment-plan-uuid", "tenant-id"],
        )?;
        let rlinks = require_json_arr(ap_res, "rlinks")?;
        assert_eq!(rlinks.len(), 1);
        let JsonValue::Object(rlink0) = &rlinks[0] else {
            return Err("rlink entry must be an object".into());
        };
        assert_eq!(require_json_str(rlink0, "href")?, "assessment-plan.json");
        assert_eq!(
            require_json_str(rlink0, "media-type")?,
            "application/oscal+json"
        );
        let hashes = require_json_arr(rlink0, "hashes")?;
        assert_eq!(hashes.len(), 1);
        let JsonValue::Object(hash0) = &hashes[0] else {
            return Err("hash entry must be an object".into());
        };
        assert_eq!(require_json_str(hash0, "algorithm")?, "SHA-256");
        let expected_ap_raw_hash =
            try_sha256(bundle.assessment_plan_canonical_json.as_bytes())?.to_hex();
        assert_eq!(require_json_str(hash0, "value")?, expected_ap_raw_hash);

        // Verify companion assessment-plan structure, domain-separated digest, and SSP resource.
        let expected_ap_domain_digest = try_sha256_domain(
            DOMAIN_POLICY_COMPLIANCE_ASSESSMENT_PLAN_SHA256_TAG,
            bundle.assessment_plan_canonical_json.as_bytes(),
        )?;
        assert_eq!(bundle.assessment_plan_digest, expected_ap_domain_digest);
        assert_ne!(
            bundle.assessment_plan_digest,
            try_sha256(bundle.assessment_plan_canonical_json.as_bytes())?
        );

        let ap_parsed = mcj1::parse(&bundle.assessment_plan_canonical_json)?;
        let JsonValue::Object(ap_root) = ap_parsed else {
            return Err("OSCAL assessment-plan root must be a JSON object".into());
        };
        assert_eq!(ap_root.len(), 1);
        let ap = require_json_obj(&ap_root, "assessment-plan")?;
        let ap_uuid = require_json_str(ap, "uuid")?;
        assert!(is_valid_oscal_uuid(ap_uuid));
        assert_eq!(
            ap_res_props.get("assessment-plan-uuid").map(String::as_str),
            Some(ap_uuid)
        );
        let ap_meta = require_json_obj(ap, "metadata")?;
        assert_eq!(require_json_str(ap_meta, "oscal-version")?, OSCAL_VERSION);
        let ap_meta_props = validate_oscal_props(
            require_json_arr(ap_meta, "props")?,
            &["tenant-id", "assessment-results-uuid"],
        )?;
        assert_eq!(
            ap_meta_props
                .get("assessment-results-uuid")
                .map(String::as_str),
            Some(ar_uuid)
        );
        let import_ssp = require_json_obj(ap, "import-ssp")?;
        let Some(ssp_res_ref_uuid) = require_json_str(import_ssp, "href")?.strip_prefix('#') else {
            return Err("import-ssp.href must reference a back-matter resource fragment".into());
        };
        assert!(is_valid_oscal_uuid(ssp_res_ref_uuid));
        let ap_bm = require_json_obj(ap, "back-matter")?;
        let ap_resources = require_json_arr(ap_bm, "resources")?;
        assert_eq!(ap_resources.len(), 1);
        let JsonValue::Object(ssp_res) = &ap_resources[0] else {
            return Err("assessment-plan back-matter resource must be an object".into());
        };
        assert_eq!(require_json_str(ssp_res, "uuid")?, ssp_res_ref_uuid);
        let ssp_props = validate_oscal_props(
            require_json_arr(ssp_res, "props")?,
            &["tenant-id", "assessment-results-uuid"],
        )?;
        assert_eq!(
            ssp_props.get("assessment-results-uuid").map(String::as_str),
            Some(ar_uuid)
        );
        let _ = require_json_obj(ap, "local-definitions")?;
        let _ = require_json_obj(ap, "reviewed-controls")?;
        Ok(())
    }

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

    fn admitted_pack(
        pack_id: &str,
        record_id: &str,
    ) -> Result<AdmittedCompliancePack, Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let rights = signed_rights(
            &verifier,
            record_id,
            pack_id,
            "ID-only technical reference mapping",
            rev,
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        Ok(admit_compliance_pack(
            pack_id,
            Some(&rights),
            &verifier,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?)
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

        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let hds_rights = signed_rights(
            &verifier,
            "rights-hds-2026",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;

        // Valid ID-only admission succeeds and mints a sealed token exposing pack metadata.
        let admitted = admit_compliance_pack(
            "hds-referentiel",
            Some(&hds_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        assert_eq!(admitted.pack_id(), "hds-referentiel");
        assert_eq!(admitted.framework(), "HDS");
        assert_eq!(admitted.framework_version(), "2.0");
        assert_eq!(admitted.rights_record_id(), "rights-hds-2026");
        assert_eq!(admitted.reviewed_by(), &rev);
        assert_eq!(admitted.expires_at_epoch_seconds(), Some(TEST_EXPIRY_EPOCH));
        assert!(!admitted.third_party_prose_redistributable());
        assert!(admitted.verify_active_at(TEST_EXPIRY_EPOCH - 1).is_ok());
        assert!(matches!(
            admitted.verify_active_at(TEST_EXPIRY_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            admitted.verify_active_at(TEST_EXPIRY_EPOCH + 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert_eq!(admitted.spec().status, PackStatus::Admitted);

        // Whitespace-only prose field is treated as absent (ID-only mapping succeeds).
        let ws_base_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: None,
        }];
        let ws_rights = signed_rights_for_controls(
            &verifier,
            "rights-hds-ws-2026",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
            &ws_base_controls,
        )?;
        let ws_only_controls = [PackControlContent {
            control_id: "HDS-2.0-ENC-01",
            verbatim_third_party_prose: Some("   \t  "),
        }];
        assert!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&ws_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ws_only_controls,
            )
            .is_ok()
        );

        // Invalid control_id in inspected pack_controls fails closed.
        let bad_ctrl = [PackControlContent {
            control_id: "BAD CONTROL",
            verbatim_third_party_prose: None,
        }];
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&hds_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &bad_ctrl,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "pack_controls.control_id",
                ..
            })
        ));

        // Attempting to bundle third-party prose fails closed via direct content inspection
        // even when a signed rights record commits to the prose control manifest digest.
        let hds_prose_rights = signed_rights_for_controls(
            &verifier,
            "rights-hds-prose-2026",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
            &PROSE_CONTROLS,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&hds_prose_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &PROSE_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Missing signature, tampered payload fields, and unauthorized reviewer all fail closed.
        let unsigned_rights = DistributionRightsRecord {
            signature_bytes: Vec::new(),
            ..hds_rights.clone()
        };
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&unsigned_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let tampered_basis = DistributionRightsRecord {
            license_basis: "Tampered license basis".to_owned(),
            ..hds_rights.clone()
        };
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&tampered_basis),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let tampered_prose_flag = DistributionRightsRecord {
            third_party_prose_redistributable: true,
            ..hds_rights.clone()
        };
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&tampered_prose_flag),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let tampered_expiry = DistributionRightsRecord {
            expires_at_epoch_seconds: None,
            ..hds_rights.clone()
        };
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&tampered_expiry),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let other_reviewer = PrincipalId::parse("untrusted-reviewer")?;
        let other_verifier = KeyedRightsVerifier::new(other_reviewer.clone());
        let untrusted_rights = signed_rights(
            &other_verifier,
            "rights-hds-untrusted",
            "hds-referentiel",
            "ID-only technical reference mapping",
            other_reviewer,
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&untrusted_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Expired rights record fails closed.
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&hds_rights),
                &verifier,
                TEST_EXPIRY_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Draft-blocked pack fails closed even with a signed rights record.
        let bsi_rights = signed_rights(
            &verifier,
            "rights-bsi-draft",
            "bsi-grundschutz",
            "pending",
            rev,
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "bsi-grundschutz",
                Some(&bsi_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn controlled_claim_templates_require_active_admission_and_block_hds_software_certification()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid_a = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let hds_token = admitted_pack("hds-referentiel", "rights-hds-claim")?;
        let ok_claim = render_controlled_claim(
            &hds_token,
            &tid_a,
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            Some(ControlledClaimScope::ClinicalEndpoints),
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert!(ok_claim.contains("HDS 2.0"));
        assert!(ok_claim.ends_with("Scope: clinical endpoint fleet."));
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &tid_a,
                PermittedClaimTemplate::AuditEvidenceSupport,
                true,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Nil tenant_id fails closed with InvalidIdentifier.
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &TenantId::nil(),
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        // Tenant-bound token fails closed for another tenant with CrossTenantViolation.
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let cis_manifest_digest =
            compute_pack_control_manifest_digest("cis-benchmarks", "8.0", &ID_ONLY_CONTROLS)?;
        let cis_rights_a = signed_rights_with(
            &verifier,
            "rights-cis-claim-tenant-a",
            Some(tid_a.clone()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer-licensed CIS token for tenant A",
            rev,
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        let cis_token_a = admit_compliance_pack(
            "cis-benchmarks",
            Some(&cis_rights_a),
            &verifier,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        assert!(
            render_controlled_claim(
                &cis_token_a,
                &tid_a,
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(matches!(
            render_controlled_claim(
                &cis_token_a,
                &tid_b,
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::CrossTenantViolation)
        ));
        // Pre-issuance and expired admission timestamps fail closed.
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &tid_a,
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                hds_token.issued_at_epoch_seconds().saturating_sub(1),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &tid_a,
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_EXPIRY_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Draft-blocked pack (bsi-grundschutz) can never be admitted or render claims.
        let Some(bsi_spec) = lookup_compliance_pack("bsi-grundschutz") else {
            return Err("bsi-grundschutz must exist in catalog".into());
        };
        let forged_draft = AdmittedCompliancePack {
            spec: bsi_spec,
            rights_record_id: "forged-bsi".to_owned(),
            reviewed_by: reviewer()?,
            tenant_id: None,
            issued_at_epoch_seconds: TEST_ISSUED_EPOCH,
            expires_at_epoch_seconds: Some(TEST_EXPIRY_EPOCH),
            third_party_prose_redistributable: false,
            inspected_control_manifest_digest: Sha256Digest::from_bytes([0x11; 32]),
            inspected_control_ids: BTreeSet::new(),
        };
        assert!(matches!(
            render_controlled_claim(
                &forged_draft,
                &tid_a,
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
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
        let ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::from([reviewer()?]),
        };
        // Multiple active holds choose lexicographically smallest hold_id deterministically.
        let active_holds = vec![
            LegalHold {
                hold_id: "hold-litigation-02".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
            LegalHold {
                hold_id: "hold-litigation-01".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: reviewer()?,
                active: true,
            },
        ];

        let active_snapshot =
            verified_hold_snapshot(tenant_a(), "dataset-audit-2026", active_holds)?;
        let active_authority = authority_with_snapshot(&active_snapshot)?;
        let empty_snapshot = verified_hold_snapshot(tenant_a(), "dataset-audit-2026", Vec::new())?;
        let empty_authority = authority_with_snapshot(&empty_snapshot)?;

        let prov_2000 = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            obligations.clone(),
            2000,
        )?;
        let ret_auth_2000 = retention_authority_with_snapshot(&prov_2000)?;
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_2000,
                &ret_auth_2000,
                &active_snapshot,
                &active_authority,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-litigation-01".to_owned(),
            })
        );
        // Invalid obligation rejected even when an active legal hold is present (defense-in-depth).
        let forged_invalid_obligations = VerifiedRetentionProvenance {
            obligations: vec![RetentionObligation {
                obligation_id: "BAD ID".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            ..prov_2000.clone()
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &forged_invalid_obligations,
                &ret_auth_2000,
                &active_snapshot,
                &active_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "obligation_id",
                ..
            })
        ));
        let prov_500 =
            verified_retention_provenance(tenant_a(), "dataset-audit-2026", obligations, 500)?;
        let ret_auth_500 = retention_authority_with_snapshot(&prov_500)?;
        let pseudo_500 = arbitrate_retention_and_erasure(
            &ctx,
            &prov_500,
            &ret_auth_500,
            &empty_snapshot,
            &empty_authority,
            TEST_NOW_EPOCH,
        )?;
        match pseudo_500 {
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days,
                governing_obligation_id,
                immutability_obligation_id,
                execution_fence,
            } => {
                assert_eq!(effective_retention_days, 1095);
                assert_eq!(governing_obligation_id, "hds.audit");
                assert_eq!(immutability_obligation_id.as_deref(), Some("hds.audit"));
                assert_eq!(execution_fence.tenant_id(), &tenant_a());
                assert_eq!(execution_fence.subject_id(), "dataset-audit-2026");
                assert!(
                    execution_fence
                        .verify_before_erasure(&empty_authority, &ret_auth_500, TEST_NOW_EPOCH)
                        .is_ok()
                );
            }
            other => {
                return Err(format!("expected PseudonymizeOnly, got {other:?}").into());
            }
        }

        let mutable_only = vec![RetentionObligation {
            obligation_id: "short.mutable".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        }];
        let prov_mutable_31 = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            mutable_only.clone(),
            31,
        )?;
        let ret_auth_mut = retention_authority_with_snapshot(&prov_mutable_31)?;
        let permitted = arbitrate_retention_and_erasure(
            &ctx,
            &prov_mutable_31,
            &ret_auth_mut,
            &empty_snapshot,
            &empty_authority,
            TEST_NOW_EPOCH,
        )?;
        match permitted {
            ErasureOutcome::PermittedErasure {
                effective_retention_days,
                execution_fence,
            } => {
                assert_eq!(effective_retention_days, 30);
                execution_fence.verify_before_erasure(
                    &empty_authority,
                    &ret_auth_mut,
                    TEST_NOW_EPOCH,
                )?;
            }
            other => {
                return Err(format!("expected PermittedErasure, got {other:?}").into());
            }
        }

        // Legal hold snapshot & individual hold tenant/subject/issuer mismatch rejections (fail closed).
        let tenant_b = TenantId::parse("0196f800-0000-7000-8000-0000000000b2")?;
        let unauthorized_issuer = PrincipalId::parse("user:untrusted-caller@example.org")?;
        let cross_tenant_snapshot =
            verified_hold_snapshot(tenant_b.clone(), "dataset-audit-2026", Vec::new())?;
        let cross_tenant_authority = authority_with_snapshot(&cross_tenant_snapshot)?;
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &cross_tenant_snapshot,
                &cross_tenant_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        // Defense-in-depth: forged VerifiedLegalHoldSnapshot carrying mismatched inner hold fields.
        let forged_cross_tenant_hold = VerifiedLegalHoldSnapshot {
            holds: vec![LegalHold {
                hold_id: "hold-other-tenant".to_owned(),
                tenant_id: tenant_b,
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: reviewer()?,
                active: true,
            }],
            ..empty_snapshot.clone()
        };
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &forged_cross_tenant_hold,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        let forged_nil_tenant_hold = VerifiedLegalHoldSnapshot {
            holds: vec![LegalHold {
                hold_id: "hold-nil-tenant".to_owned(),
                tenant_id: TenantId::nil(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: reviewer()?,
                active: true,
            }],
            ..empty_snapshot.clone()
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &forged_nil_tenant_hold,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "hold.tenant_id",
                ..
            })
        ));
        let forged_bad_subject_hold = VerifiedLegalHoldSnapshot {
            holds: vec![LegalHold {
                hold_id: "hold-bad-subj".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "BAD SUBJECT".to_owned(),
                issued_by: reviewer()?,
                active: true,
            }],
            ..empty_snapshot.clone()
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &forged_bad_subject_hold,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "hold.subject_id",
                ..
            })
        ));
        let wrong_subject_snapshot =
            verified_hold_snapshot(tenant_a(), "dataset-billing-2026", Vec::new())?;
        let wrong_subject_authority = authority_with_snapshot(&wrong_subject_snapshot)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &wrong_subject_snapshot,
                &wrong_subject_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let forged_wrong_subject_hold = VerifiedLegalHoldSnapshot {
            holds: vec![LegalHold {
                hold_id: "hold-other-dataset".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-billing-2026".to_owned(),
                issued_by: reviewer()?,
                active: true,
            }],
            ..empty_snapshot.clone()
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &forged_wrong_subject_hold,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let unauth_issuer_snapshot = verified_hold_snapshot(
            tenant_a(),
            "dataset-audit-2026",
            vec![LegalHold {
                hold_id: "hold-unauth".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: unauthorized_issuer,
                active: true,
            }],
        )?;
        let unauth_issuer_authority = authority_with_snapshot(&unauth_issuer_snapshot)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &unauth_issuer_snapshot,
                &unauth_issuer_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let empty_issuer_ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::new(),
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &empty_issuer_ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &active_snapshot,
                &active_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let nil_ctx = ErasureArbitrationContext {
            tenant_id: TenantId::nil(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::new(),
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &nil_ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &empty_snapshot,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        let bad_subj_ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "BAD SUBJECT".to_owned(),
            authorized_hold_issuers: BTreeSet::new(),
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &bad_subj_ctx,
                &prov_mutable_31,
                &ret_auth_mut,
                &empty_snapshot,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "subject_id",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn evidence_02_projection_validates_with_munio_evidence_and_oscal_is_deterministic()
    -> Result<(), Box<dyn std::error::Error>> {
        let hds_token = admitted_pack("hds-referentiel", "rights-hds-2026")?;
        let anssi_token = admitted_pack("anssi-guides", "rights-anssi-2026")?;
        let check = ComplianceCheckInput {
            record_id: "rec-policy-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-icu-01".to_owned(),
            policy_revision_digest: try_sha256(b"policy-rev-1")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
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

        // Round-trip ALL four ComplianceCheckStatus variants through munio-evidence's full
        // authenticated verifier (`verify_evidence_authenticated` + `PinnedSignaturePolicy`).
        let signer_pubkey = b"munio-policy-test-agent-icu-01-pubkey";
        let mut sig_policy = PinnedSignaturePolicy::new(KeyedEvidenceBackend);
        sig_policy.register(
            SignatureContext::OuterRecord,
            "agent-icu-01",
            PinnedSignerKey::new("ml-dsa-65", signer_pubkey.to_vec())?,
        )?;

        for status in [
            ComplianceCheckStatus::Pass,
            ComplianceCheckStatus::Fail,
            ComplianceCheckStatus::NotApplicable,
            ComplianceCheckStatus::Unknown,
        ] {
            let status_check = ComplianceCheckInput {
                status,
                ..check.clone()
            };
            let unsigned = project_evidence_02_compliance_assessment(
                &status_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )?;

            // Unsigned projection omits signature.digest and signature.value and must fail
            // schema validation until signed via `attach_signature`.
            let JsonValue::Object(unsigned_root) = unsigned.unsigned_record() else {
                return Err("unsigned root must be JSON object".into());
            };
            let unsigned_sig = require_json_obj(unsigned_root, "signature")?;
            assert!(!unsigned_sig.contains_key("digest"));
            assert!(!unsigned_sig.contains_key("value"));
            let unsigned_json = unsigned.unsigned_record().to_canonical_string()?;
            assert!(validate_evidence_schema_bytes(unsigned_json.as_bytes()).is_err());

            // Signing payload matches munio-evidence's exact domain-separated outer payload.
            assert_eq!(
                unsigned.signing_payload(),
                evidence_outer_signing_payload(unsigned.unsigned_record())?.as_slice()
            );

            // Empty and oversized signature attachments fail closed, while exact max bound succeeds.
            assert!(matches!(
                unsigned.clone().attach_signature(&[]),
                Err(PolicyError::InvalidDocument(_))
            ));
            let exact_max_raw = vec![0xAB; (MAX_SIGNATURE_VALUE_BYTES / 4) * 3];
            assert_eq!(
                encode_standard(&exact_max_raw).len(),
                MAX_SIGNATURE_VALUE_BYTES
            );
            assert!(unsigned.clone().attach_signature(&exact_max_raw).is_ok());
            let oversized = vec![0xAB; (MAX_SIGNATURE_VALUE_BYTES / 4) * 3 + 1];
            assert!(matches!(
                unsigned.clone().attach_signature(&oversized),
                Err(PolicyError::BoundExceeded {
                    collection: "signature.value",
                    ..
                })
            ));

            // Sign the exact payload, attach raw signature bytes, and authenticate end-to-end.
            let raw_sig =
                KeyedEvidenceBackend::sign_payload(signer_pubkey, unsigned.signing_payload())?;
            let signed = unsigned.clone().attach_signature(&raw_sig)?;
            let raw_json = signed.to_canonical_string()?;
            let authenticated = verify_evidence_authenticated(raw_json.as_bytes(), &sig_policy)?;
            assert_eq!(
                authenticated.evidence().signature_verification(),
                SignatureVerificationState::Authenticated
            );

            // Tampered signature bytes fail authenticated verification.
            let mut tampered_sig = raw_sig.clone();
            tampered_sig[0] ^= 0xFF;
            let bad_signed = unsigned.attach_signature(&tampered_sig)?;
            let bad_json = bad_signed.to_canonical_string()?;
            assert!(verify_evidence_authenticated(bad_json.as_bytes(), &sig_policy).is_err());

            let JsonValue::Object(root) = &signed else {
                return Err("signed root must be JSON object".into());
            };
            let result_obj = require_json_obj(root, "result")?;
            assert_eq!(require_json_str(result_obj, "status")?, status.as_str());
            assert_eq!(
                result_obj.get("status_id"),
                Some(&JsonValue::Int(status.status_id()))
            );
            if status == ComplianceCheckStatus::NotApplicable {
                assert_eq!(require_json_str(result_obj, "detail")?, "not_applicable");
            } else {
                assert!(!result_obj.contains_key("detail"));
            }
            let sig_obj = require_json_obj(root, "signature")?;
            assert_eq!(
                require_json_str(sig_obj, "digest")?,
                format!("sha256:{}", try_sha256(&raw_sig)?.to_hex())
            );
            assert_eq!(
                require_json_str(sig_obj, "value")?,
                encode_standard(&raw_sig)
            );
        }

        // Pack admission enforcement at Evidence 0.2 boundary (unknown, draft-blocked, mismatched token,
        // version mismatch).
        let unknown_pack_check = ComplianceCheckInput {
            pack_id: "unknown-pack".to_owned(),
            ..check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &unknown_pack_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let blocked_pack_check = ComplianceCheckInput {
            pack_id: "bsi-grundschutz".to_owned(),
            pack_version: "2023".to_owned(),
            ..check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &blocked_pack_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &check,
                &anssi_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let wrong_version_check = ComplianceCheckInput {
            pack_version: "2.0.0".to_owned(),
            ..check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &wrong_version_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let admitted_slice = [hds_token.clone()];
        let oscal_a = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&check),
            &admitted_slice,
            &AllowAllRevocationChecker,
        );
        let oscal_b = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&check),
            &admitted_slice,
            &AllowAllRevocationChecker,
        );
        assert_eq!(oscal_a, oscal_b);
        if let Ok(bundle) = oscal_a {
            assert!(
                bundle
                    .canonical_json
                    .contains("\"oscal-version\":\"1.2.3\"")
            );
            let expected_digest = try_sha256_domain(
                DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
                bundle.canonical_json.as_bytes(),
            );
            assert_eq!(expected_digest.ok(), Some(bundle.digest));
            assert_ne!(bundle.digest, try_sha256(bundle.canonical_json.as_bytes())?);
            assert_valid_oscal_1_2_bundle(&bundle, EXPORT_UUID_1, 1)?;
        }

        // Duplicate record_id rejected in OSCAL export.
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_2,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[check.clone(), check.clone()],
                &admitted_slice,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Invalid asset_id rejected in OSCAL export.
        let mut bad_check = check;
        bad_check.asset_id = "BAD ASSET".to_owned();
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_3,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[bad_check],
                &admitted_slice,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "asset_id",
                ..
            })
        ));
        Ok(())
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
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        assert!(matches!(
            admit_compliance_pack(
                "unknown-pack",
                None,
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                None,
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut rights = signed_rights(
            &verifier,
            "BAD RECORD",
            "nist-800-53",
            "Public domain NIST",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            true,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "rights_record.record_id",
                ..
            })
        ));
        rights = signed_rights(
            &verifier,
            "rights-nist-1",
            "disa-stig",
            "Public domain NIST",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            true,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        rights = signed_rights(
            &verifier,
            "rights-nist-1",
            "nist-800-53",
            "   ",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            true,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        rights = signed_rights_for_controls(
            &verifier,
            "rights-nist-1",
            "nist-800-53",
            "Public domain NIST",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            true,
            &PROSE_CONTROLS,
        )?;
        assert!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&rights),
                &verifier,
                TEST_NOW_EPOCH,
                &PROSE_CONTROLS
            )
            .is_ok()
        );
        rights = signed_rights_for_controls(
            &verifier,
            "rights-nist-1",
            "nist-800-53",
            "Public domain NIST",
            rev,
            Some(TEST_EXPIRY_EPOCH),
            false,
            &PROSE_CONTROLS,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&rights),
                &verifier,
                TEST_NOW_EPOCH,
                &PROSE_CONTROLS
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // render_controlled_claim AuditEvidenceSupport without scope omits Scope suffix.
        let hds_claim_token = admitted_pack("hds-referentiel", "rights-hds-claim-audit")?;
        let audit_claim = render_controlled_claim(
            &hds_claim_token,
            &tenant_a(),
            PermittedClaimTemplate::AuditEvidenceSupport,
            false,
            None,
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert!(audit_claim.contains("Signed evidence export"));
        assert!(!audit_claim.contains("Scope:"));

        // arbitrate_retention_and_erasure error paths & tie-breakers
        let erasure_ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::from([reviewer()?]),
        };
        let empty_erasure_snap =
            verified_hold_snapshot(tenant_a(), "dataset-audit-2026", Vec::new())?;
        let empty_erasure_auth = authority_with_snapshot(&empty_erasure_snap)?;
        let base_prov = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![RetentionObligation {
                obligation_id: "ob.base".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            10,
        )?;
        let base_ret_auth = retention_authority_with_snapshot(&base_prov)?;
        let forged_empty_obs = VerifiedRetentionProvenance {
            obligations: Vec::new(),
            ..base_prov.clone()
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &forged_empty_obs,
                &base_ret_auth,
                &empty_erasure_snap,
                &empty_erasure_auth,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let forged_zero_ob = VerifiedRetentionProvenance {
            obligations: vec![RetentionObligation {
                obligation_id: "ob.zero".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 0,
                audit_immutable: false,
            }],
            ..base_prov
        };
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &forged_zero_ob,
                &base_ret_auth,
                &empty_erasure_snap,
                &empty_erasure_auth,
                TEST_NOW_EPOCH,
            ),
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
        let prov_tied_100 =
            verified_retention_provenance(tenant_a(), "dataset-audit-2026", tied_obs.clone(), 100)?;
        let ret_auth_tied_100 = retention_authority_with_snapshot(&prov_tied_100)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_tied_100,
                &ret_auth_tied_100,
                &empty_erasure_snap,
                &empty_erasure_auth,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id,
                immutability_obligation_id: None,
                ..
            }) if governing_obligation_id == "ob.a"
        ));
        // Invalid hold_id rejected; inactive hold ignored; larger active hold does not replace smaller
        let forged_bad_hold_snap = VerifiedLegalHoldSnapshot {
            holds: vec![LegalHold {
                hold_id: "BAD HOLD".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: reviewer()?,
                active: false,
            }],
            ..empty_erasure_snap.clone()
        };
        let prov_tied_400 =
            verified_retention_provenance(tenant_a(), "dataset-audit-2026", tied_obs, 400)?;
        let ret_auth_tied_400 = retention_authority_with_snapshot(&prov_tied_400)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_tied_400,
                &ret_auth_tied_400,
                &forged_bad_hold_snap,
                &empty_erasure_auth,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "hold_id",
                ..
            })
        ));
        let ordered_holds_snap = verified_hold_snapshot(
            tenant_a(),
            "dataset-audit-2026",
            vec![
                LegalHold {
                    hold_id: "hold-00-inactive".to_owned(),
                    tenant_id: tenant_a(),
                    subject_id: "dataset-audit-2026".to_owned(),
                    issued_by: reviewer()?,
                    active: false,
                },
                LegalHold {
                    hold_id: "hold-01".to_owned(),
                    tenant_id: tenant_a(),
                    subject_id: "dataset-audit-2026".to_owned(),
                    issued_by: reviewer()?,
                    active: true,
                },
                LegalHold {
                    hold_id: "hold-99".to_owned(),
                    tenant_id: tenant_a(),
                    subject_id: "dataset-audit-2026".to_owned(),
                    issued_by: reviewer()?,
                    active: true,
                },
            ],
        )?;
        let ordered_holds_auth = authority_with_snapshot(&ordered_holds_snap)?;
        assert_eq!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_tied_400,
                &ret_auth_tied_400,
                &ordered_holds_snap,
                &ordered_holds_auth,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-01".to_owned(),
            })
        );

        // ComplianceCheckStatus all variants match munio-evidence's status_from_status_id mapping.
        for (st, label, id, detail) in [
            (ComplianceCheckStatus::Pass, "pass", 1, "pass"),
            (ComplianceCheckStatus::Fail, "fail", 3, "fail"),
            (
                ComplianceCheckStatus::NotApplicable,
                "other",
                99,
                "not_applicable",
            ),
            (ComplianceCheckStatus::Unknown, "unknown", 0, "unknown"),
        ] {
            assert_eq!(st.as_str(), label);
            assert_eq!(st.status_id(), id);
            assert_eq!(st.evaluation_detail(), detail);
            assert_eq!(status_from_status_id(id), Some(label));
        }

        let hds_token = admitted_pack("hds-referentiel", "rights-hds-2026")?;
        let anssi_token = admitted_pack("anssi-guides", "rights-anssi-2026")?;
        let hds_only = [hds_token.clone()];

        // project_evidence_02_compliance_assessment error paths
        let base_check = ComplianceCheckInput {
            record_id: "rec-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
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
            project_evidence_02_compliance_assessment(
                &nil_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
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
            project_evidence_02_compliance_assessment(
                &bad_rec,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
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
            project_evidence_02_compliance_assessment(
                &bad_tok,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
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
            project_evidence_02_compliance_assessment(
                &empty_maps,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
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
            project_evidence_02_compliance_assessment(
                &bad_map,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "mappings.framework",
                ..
            })
        ));

        // Strict RFC 3339 validation on Evidence 0.2 projection (including pre-epoch UTC boundary).
        for bad_ts in [
            "not-a-timestamp",
            "1970-01-01T00:00:00+01:00",
            "2026-02-29T10:00:00Z",
            "2026-12-14t10:00:00Z",
            "2026-12-14T10:00:60Z",
            "2026-12-14T10:00:00+24:00",
            "2026-12-14T10:00:00.Z",
            "2026-12-14T10:00:00.1234567890Z",
            "2026-12-14T10:00:00",
        ] {
            let bad_ts_check = ComplianceCheckInput {
                collected_at_rfc3339: bad_ts.to_owned(),
                ..base_check.clone()
            };
            assert!(matches!(
                project_evidence_02_compliance_assessment(
                    &bad_ts_check,
                    &hds_token,
                    &[],
                    TEST_NOW_EPOCH,
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::InvalidIdentifier {
                    field: "collected_at_rfc3339",
                    ..
                })
            ));
        }
        // Epoch boundaries, leap day, fractional seconds, and numeric offsets round-trip through
        // munio-evidence verifier cleanly.
        for good_ts in [
            "1970-01-01T00:00:00Z",
            "1970-01-01T01:00:00+01:00",
            "1970-01-01T00:00:00-01:00",
            "2024-02-29T23:59:59Z",
            "2000-02-29T00:00:00.123456789+02:30",
            "2026-12-14T10:00:00-05:00",
        ] {
            let good_ts_check = ComplianceCheckInput {
                collected_at_rfc3339: good_ts.to_owned(),
                ..base_check.clone()
            };
            let projected = project_evidence_02_compliance_assessment(
                &good_ts_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )?;
            let raw_sig =
                KeyedEvidenceBackend::sign_payload(b"ts-key", projected.signing_payload())?;
            let signed = projected.attach_signature(&raw_sig)?;
            let raw = signed.to_canonical_string()?;
            assert!(
                validate_evidence_schema_bytes(raw.as_bytes()).is_ok(),
                "expected Evidence 0.2 round-trip success for timestamp `{good_ts}`"
            );
        }

        // Strict RFC 4122 v4/v5 UUID validation helper boundaries.
        assert!(is_valid_oscal_uuid(EXPORT_UUID_1));
        assert!(is_valid_oscal_uuid(EXPORT_UUID_3));
        for bad_uuid in [
            "exp-1",
            "00000000-0000-0000-0000-000000000000",
            "aaaaaaaa-aaaa-3aaa-8aaa-aaaaaaaaaaaa",
            "aaaaaaaa-aaaa-4aaa-7aaa-aaaaaaaaaaaa",
            "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaag",
            "aaaaaaaa_aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        ] {
            assert!(!is_valid_oscal_uuid(bad_uuid));
        }

        // export_oscal_1_2_assessment_results error paths, pack admission, OSCAL token syntax,
        // multi-framework control-selections, and all 4 statuses.
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "BAD EXPORT",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "export_id",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "exp-1",
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "export_id",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                TenantId::nil(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "bad timestamp",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "generated_at_rfc3339",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Missing / mismatched / version-mismatched / blocked packs rejected by OSCAL exporter.
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                &[],
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let blocked_oscal_chk = ComplianceCheckInput {
            pack_id: "bsi-grundschutz".to_owned(),
            pack_version: "2023".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[blocked_oscal_chk],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let wrong_ver_oscal_chk = ComplianceCheckInput {
            pack_version: "2.0.0".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[wrong_ver_oscal_chk],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let other_tid = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let cross_chk = ComplianceCheckInput {
            tenant_id: other_tid,
            ..base_check.clone()
        };
        assert_eq!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[cross_chk],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        // OSCAL token syntax rejections for check_id and control_id (leading digits, parentheses, spaces).
        for bad_id in ["BAD CHECK", "1.1", "AC-2(1)", ""] {
            let bad_chk_tok = ComplianceCheckInput {
                check_id: bad_id.to_owned(),
                ..base_check.clone()
            };
            assert!(matches!(
                export_oscal_1_2_assessment_results(
                    EXPORT_UUID_1,
                    tenant_a(),
                    "2026-12-14T10:05:00Z",
                    TEST_NOW_EPOCH,
                    &[bad_chk_tok],
                    &hds_only,
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::InvalidIdentifier {
                    field: "check_id",
                    ..
                })
            ));
            let bad_ctrl_tok = ComplianceCheckInput {
                mappings: vec![ControlMapping {
                    framework: "HDS".to_owned(),
                    framework_version: "2.0".to_owned(),
                    control_id: bad_id.to_owned(),
                    mapping_version: "1.0".to_owned(),
                }],
                ..base_check.clone()
            };
            assert!(matches!(
                export_oscal_1_2_assessment_results(
                    EXPORT_UUID_1,
                    tenant_a(),
                    "2026-12-14T10:05:00Z",
                    TEST_NOW_EPOCH,
                    &[bad_ctrl_tok],
                    &hds_only,
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::InvalidIdentifier {
                    field: "mappings.control_id",
                    ..
                })
            ));
        }
        let bad_chk_ver = ComplianceCheckInput {
            pack_version: "bad ver".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[bad_chk_ver],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "pack_version",
                ..
            })
        ));
        let bad_chk_ts = ComplianceCheckInput {
            collected_at_rfc3339: "2025-02-29T10:00:00Z".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[bad_chk_ts],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "collected_at_rfc3339",
                ..
            })
        ));
        let empty_oscal_maps = ComplianceCheckInput {
            mappings: Vec::new(),
            ..base_check.clone()
        };
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &[empty_oscal_maps],
                &hds_only,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Duplicate control_id across two frameworks produces two separate framework-qualified
        // control-selections without collapsing them.
        let multi_fw_checks = vec![
            ComplianceCheckInput {
                record_id: "rec-hds-shared".to_owned(),
                pack_id: "hds-referentiel".to_owned(),
                pack_version: "2.0".to_owned(),
                check_id: "CHK-SHARED-1".to_owned(),
                mappings: vec![ControlMapping {
                    framework: "HDS".to_owned(),
                    framework_version: "2.0".to_owned(),
                    control_id: "CTRL-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                }],
                ..base_check.clone()
            },
            ComplianceCheckInput {
                record_id: "rec-anssi-shared".to_owned(),
                pack_id: "anssi-guides".to_owned(),
                pack_version: "2024".to_owned(),
                check_id: "CHK-SHARED-2".to_owned(),
                mappings: vec![ControlMapping {
                    framework: "ANSSI".to_owned(),
                    framework_version: "2024".to_owned(),
                    control_id: "CTRL-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                }],
                ..base_check.clone()
            },
        ];
        let multi_fw_bundle = export_oscal_1_2_assessment_results(
            EXPORT_UUID_2,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            &multi_fw_checks,
            &[hds_token, anssi_token],
            &AllowAllRevocationChecker,
        )?;
        assert_valid_oscal_1_2_bundle(&multi_fw_bundle, EXPORT_UUID_2, 2)?;
        let parsed_multi = mcj1::parse(&multi_fw_bundle.canonical_json)?;
        let JsonValue::Object(multi_root) = parsed_multi else {
            return Err("OSCAL root must be object".into());
        };
        let multi_ar = require_json_obj(&multi_root, "assessment-results")?;
        let multi_results = require_json_arr(multi_ar, "results")?;
        let JsonValue::Object(multi_res0) = &multi_results[0] else {
            return Err("result entry must be object".into());
        };
        let multi_reviewed = require_json_obj(multi_res0, "reviewed-controls")?;
        let multi_sels = require_json_arr(multi_reviewed, "control-selections")?;
        assert_eq!(
            multi_sels.len(),
            2,
            "equal control_id in HDS 2.0 and ANSSI 2024 must produce two framework-qualified control-selections"
        );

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
            EXPORT_UUID_ALL,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            &all_status_checks,
            &hds_only,
            &AllowAllRevocationChecker,
        )?;
        assert_valid_oscal_1_2_bundle(&bundle, EXPORT_UUID_ALL, 4)?;
        assert!(bundle.canonical_json.contains("\"state\":\"satisfied\""));
        assert!(
            bundle
                .canonical_json
                .contains("\"state\":\"not-satisfied\"")
        );
        assert!(!bundle.canonical_json.contains("\"not-applicable\""));
        assert!(!bundle.canonical_json.contains("\"undetermined\""));
        assert!(
            bundle
                .canonical_json
                .contains("\"value\":\"not_applicable\"")
        );
        assert!(bundle.canonical_json.contains("\"value\":\"unknown\""));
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

        // Controlled claim scope renders explicit Scope suffix; None omits it.
        let hds_scope_token = admitted_pack("hds-referentiel", "rights-hds-scope-check")?;
        let with_scope = render_controlled_claim(
            &hds_scope_token,
            &tenant_a(),
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            Some(ControlledClaimScope::ProductionTenant),
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert!(with_scope.ends_with("Scope: production tenant scope."));
        let without_scope = render_controlled_claim(
            &hds_scope_token,
            &tenant_a(),
            PermittedClaimTemplate::TechnicalControlAlignment,
            false,
            None,
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert!(!without_scope.contains("Scope:"));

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
        let erasure_ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::new(),
        };
        let empty_snap = verified_hold_snapshot(tenant_a(), "dataset-audit-2026", Vec::new())?;
        let empty_auth = authority_with_snapshot(&empty_snap)?;
        let prov_ba = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![ob_b.clone(), ob_a.clone(), ob_short.clone()],
            100,
        )?;
        let ret_auth_ba = retention_authority_with_snapshot(&prov_ba)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_ba,
                &ret_auth_ba,
                &empty_snap,
                &empty_auth,
                TEST_NOW_EPOCH,
            )?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id,
                immutability_obligation_id: None,
                ..
            } if governing_obligation_id == "alpha.ret"
        ));
        let prov_ab = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![ob_a, ob_b.clone(), ob_short],
            100,
        )?;
        let ret_auth_ab = retention_authority_with_snapshot(&prov_ab)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_ab,
                &ret_auth_ab,
                &empty_snap,
                &empty_auth,
                TEST_NOW_EPOCH,
            )?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 365,
                governing_obligation_id,
                immutability_obligation_id: None,
                ..
            } if governing_obligation_id == "alpha.ret"
        ));
        let prov_elapsed =
            verified_retention_provenance(tenant_a(), "dataset-audit-2026", vec![ob_b], 365)?;
        let ret_auth_elapsed = retention_authority_with_snapshot(&prov_elapsed)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_elapsed,
                &ret_auth_elapsed,
                &empty_snap,
                &empty_auth,
                TEST_NOW_EPOCH,
            )?,
            ErasureOutcome::PermittedErasure {
                effective_retention_days: 365,
                ..
            }
        ));

        // When all retention periods have elapsed (`record_age_days >= longest_days`), a shorter
        // immutable obligation still forces PseudonymizeOnly while accurately distinguishing
        // longest-retention provenance from immutability provenance (deterministically selecting
        // the lexicographically smallest immutable obligation_id across input permutations).
        let long_mutable = RetentionObligation {
            obligation_id: "long.mutable".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 1095,
            audit_immutable: false,
        };
        let immut_z = RetentionObligation {
            obligation_id: "z.immutable".to_owned(),
            framework: "HDS".to_owned(),
            min_retention_days: 180,
            audit_immutable: true,
        };
        let immut_a = RetentionObligation {
            obligation_id: "a.immutable".to_owned(),
            framework: "NIS2".to_owned(),
            min_retention_days: 90,
            audit_immutable: true,
        };
        let prov_immut_1 = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![long_mutable.clone(), immut_z.clone(), immut_a.clone()],
            2000,
        )?;
        let ret_auth_immut_1 = retention_authority_with_snapshot(&prov_immut_1)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_immut_1,
                &ret_auth_immut_1,
                &empty_snap,
                &empty_auth,
                TEST_NOW_EPOCH,
            )?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 1095,
                governing_obligation_id,
                immutability_obligation_id,
                ..
            } if governing_obligation_id == "long.mutable"
                && immutability_obligation_id.as_deref() == Some("a.immutable")
        ));
        let prov_immut_2 = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![immut_a, long_mutable, immut_z],
            2000,
        )?;
        let ret_auth_immut_2 = retention_authority_with_snapshot(&prov_immut_2)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &erasure_ctx,
                &prov_immut_2,
                &ret_auth_immut_2,
                &empty_snap,
                &empty_auth,
                TEST_NOW_EPOCH,
            )?,
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days: 1095,
                governing_obligation_id,
                immutability_obligation_id,
                ..
            } if governing_obligation_id == "long.mutable"
                && immutability_obligation_id.as_deref() == Some("a.immutable")
        ));
        Ok(())
    }

    #[test]
    fn rfc3339_timestamp_and_oscal_uuid_derivation_edge_cases()
    -> Result<(), Box<dyn std::error::Error>> {
        // Valid 30-day months, leap days, fractional precision, epoch boundaries, and max offsets.
        for valid in [
            "1970-01-01T00:00:00Z",
            "1970-01-01T00:00:59+00:00",
            "1970-01-01T00:01:00+00:01",
            "1970-01-01T00:02:00+00:02",
            "1970-01-01T01:02:00+01:02",
            "1970-01-01T23:59:00+23:59",
            "1970-01-02T00:00:00+23:59",
            "2026-04-30T00:00:00Z",
            "2026-06-30T23:59:59.1Z",
            "2026-09-30T12:34:56.123456789+02:00",
            "2026-11-30T08:15:30-05:30",
            "2024-02-29T23:59:59Z",
            "2000-02-29T00:00:00+00:00",
        ] {
            assert!(
                parse_rfc3339_utc_instant(valid).is_some(),
                "expected valid RFC 3339 timestamp: {valid}"
            );
        }

        // Reject each single-position separator, range, calendar, fractional, and offset violation
        // (including RFC 3339 unknown-local-offset `-00:00`).
        for invalid in [
            "2026-12-14T10:00:00-00:00",
            "1970-01-01T00:00:59+00:01",
            "1970-01-01T01:01:00+01:02",
            "1970-01-01T01:01:59+01:02",
            "1970-01-01T23:58:59+23:59",
            "2026/04-30T00:00:00Z",
            "2026-04/30T00:00:00Z",
            "2026-04-30 00:00:00Z",
            "2026-04-30T00-00:00Z",
            "2026-04-30T00:00-00Z",
            "1969-12-31T23:59:59Z",
            "1969-12-31T23:30:00-01:00",
            "2026-00-15T00:00:00Z",
            "2026-13-15T00:00:00Z",
            "2026-04-00T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-30T24:00:00Z",
            "2026-04-30T00:60:00Z",
            "2026-04-30T00:00:60Z",
            "2026-04-30T00:00:00.Z",
            "2026-04-30T00:00:00.1234567890Z",
            "2026-04-30T00:00:00.123",
            "2026-04-30T00:00:00",
            "2026-04-30T00:00:00Z0",
            "2026-04-30T00:00:00+0200",
            "2026-04-30T00:00:00+02-00",
            "2026-04-30T00:00:00+02:000",
            "2026-04-30T00:00:00+24:00",
            "2026-04-30T00:00:00+00:60",
            "2026-04-30T00:00:00+ab:00",
            "2026-04-30T00:00:00+00:ab",
        ] {
            assert!(
                parse_rfc3339_utc_instant(invalid).is_none(),
                "expected invalid RFC 3339 timestamp: {invalid}"
            );
        }

        // Verify derived OSCAL UUID strictly sets RFC 4122 version 5 and variant 1 bits.
        for seed in ["seed-a", "seed-b", "seed-c", "seed-d", "seed-e"] {
            let derived = derive_oscal_uuid("assessment", &[seed])?;
            assert!(is_valid_oscal_uuid(&derived));
            assert_eq!(derived.as_bytes()[14], b'5');
            assert!(matches!(derived.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
            // Determinism check and version-5 bit preservation against non-zero low nibbles.
            assert_eq!(derived, derive_oscal_uuid("assessment", &[seed])?);
        }

        // Exact boundaries for is_oscal_token, days_from_unix_epoch, and catalog draft-block invariant.
        assert!(is_oscal_token(&"a".repeat(256)));
        assert!(!is_oscal_token(&"a".repeat(257)));
        assert!(!is_oscal_token(&"a".repeat(300)));
        assert_eq!(days_from_unix_epoch(1970, 1, 1), 0);
        assert_eq!(days_from_unix_epoch(1970, 2, 1), 31);
        assert_eq!(days_from_unix_epoch(1970, 3, 1), 59);
        assert_eq!(days_from_unix_epoch(1970, 4, 1), 90);
        assert_eq!(days_from_unix_epoch(2024, 3, 1), 19_783);
        for spec in &COMPLIANCE_PACK_CATALOG {
            assert_eq!(
                spec.status == PackStatus::DraftBlocked,
                spec.distribution_mode == DistributionMode::DraftBlockedPendingRightsReview
            );
        }
        Ok(())
    }

    #[test]
    fn export_enforces_expiry_framework_binding_capacity_and_controlled_claims()
    -> Result<(), Box<dyn std::error::Error>> {
        let hds_token = admitted_pack("hds-referentiel", "rights-hds-2026")?;
        let anssi_token = admitted_pack("anssi-guides", "rights-anssi-2026")?;
        let check = ComplianceCheckInput {
            record_id: "rec-bound-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-bound")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-ENC-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };

        // Export at exact expiry (TEST_EXPIRY_EPOCH) and after expiry fails closed on both
        // Evidence 0.2 projection and OSCAL 1.2.3 export.
        for expired_now in [TEST_EXPIRY_EPOCH, TEST_EXPIRY_EPOCH + 1] {
            assert!(matches!(
                project_evidence_02_compliance_assessment(
                    &check,
                    &hds_token,
                    &[],
                    expired_now,
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
            assert!(matches!(
                export_oscal_1_2_assessment_results(
                    EXPORT_UUID_1,
                    tenant_a(),
                    "2026-12-14T10:05:00Z",
                    expired_now,
                    std::slice::from_ref(&check),
                    std::slice::from_ref(&hds_token),
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // Foreign framework and mismatched framework version are rejected in BOTH exporters.
        let foreign_fw_check = ComplianceCheckInput {
            mappings: vec![ControlMapping {
                framework: "INVENTED-FW".to_owned(),
                framework_version: "1.0".to_owned(),
                control_id: "INV-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            ..check.clone()
        };
        let wrong_fw_ver_check = ComplianceCheckInput {
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "1.1".to_owned(),
                control_id: "HDS-1.1-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            ..check.clone()
        };
        for bad_map_check in [&foreign_fw_check, &wrong_fw_ver_check] {
            assert!(matches!(
                project_evidence_02_compliance_assessment(
                    bad_map_check,
                    &hds_token,
                    &[],
                    TEST_NOW_EPOCH,
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
            assert!(matches!(
                export_oscal_1_2_assessment_results(
                    EXPORT_UUID_1,
                    tenant_a(),
                    "2026-12-14T10:05:00Z",
                    TEST_NOW_EPOCH,
                    std::slice::from_ref(bad_map_check),
                    std::slice::from_ref(&hds_token),
                    &AllowAllRevocationChecker,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // Crosswalk to another framework succeeds ONLY when that framework has an active admitted
        // pack token, and fails closed if the crosswalk token is absent or expired.
        let crosswalk_check = ComplianceCheckInput {
            mappings: vec![
                ControlMapping {
                    framework: "HDS".to_owned(),
                    framework_version: "2.0".to_owned(),
                    control_id: "HDS-2.0-ENC-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                },
                ControlMapping {
                    framework: "ANSSI".to_owned(),
                    framework_version: "2024".to_owned(),
                    control_id: "ANSSI-TLS-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                },
            ],
            ..check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&anssi_token),
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let short_lived_anssi_rights = signed_rights(
            &verifier,
            "rights-anssi-short",
            "anssi-guides",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_NOW_EPOCH),
            false,
        )?;
        let short_lived_anssi = admit_compliance_pack(
            "anssi-guides",
            Some(&short_lived_anssi_rights),
            &verifier,
            TEST_NOW_EPOCH - 1,
            &ID_ONLY_CONTROLS,
        )?;
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&short_lived_anssi),
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token.clone(), anssi_token],
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token.clone(), short_lived_anssi],
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Mapping capacity bounds (exact cap succeeds; cap + 1 returns BoundExceeded) in both
        // exporters.
        let cap_control_ids: Vec<String> = (0..MAX_MAPPINGS_PER_CHECK)
            .map(|i| format!("HDS-CTRL-{i:03}"))
            .collect();
        let cap_pack_controls: Vec<PackControlContent<'_>> = cap_control_ids
            .iter()
            .map(|id| PackControlContent {
                control_id: id.as_str(),
                verbatim_third_party_prose: None,
            })
            .collect();
        let cap_hds_rights = signed_rights_for_controls(
            &verifier,
            "rights-hds-cap",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
            &cap_pack_controls,
        )?;
        let cap_hds_token = admit_compliance_pack(
            "hds-referentiel",
            Some(&cap_hds_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &cap_pack_controls,
        )?;
        let max_mappings: Vec<ControlMapping> = cap_control_ids
            .iter()
            .map(|cid| ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: cid.clone(),
                mapping_version: "1.0".to_owned(),
            })
            .collect();
        let cap_map_check = ComplianceCheckInput {
            mappings: max_mappings.clone(),
            ..check.clone()
        };
        assert!(
            project_evidence_02_compliance_assessment(
                &cap_map_check,
                &cap_hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&cap_map_check),
                std::slice::from_ref(&cap_hds_token),
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        let mut over_mappings = max_mappings;
        over_mappings.push(ControlMapping {
            framework: "HDS".to_owned(),
            framework_version: "2.0".to_owned(),
            control_id: "HDS-CTRL-OVER".to_owned(),
            mapping_version: "1.0".to_owned(),
        });
        let over_map_check = ComplianceCheckInput {
            mappings: over_mappings,
            ..check.clone()
        };
        assert_eq!(
            project_evidence_02_compliance_assessment(
                &over_map_check,
                &cap_hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::BoundExceeded {
                collection: "mappings",
                max: MAX_MAPPINGS_PER_CHECK,
                found: MAX_MAPPINGS_PER_CHECK + 1,
            })
        );
        assert_eq!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&over_map_check),
                std::slice::from_ref(&cap_hds_token),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::BoundExceeded {
                collection: "mappings",
                max: MAX_MAPPINGS_PER_CHECK,
                found: MAX_MAPPINGS_PER_CHECK + 1,
            })
        );

        // OSCAL check count capacity boundary (exact MAX_OSCAL_EXPORT_CHECKS succeeds within
        // MCJ-1 limits; MAX_OSCAL_EXPORT_CHECKS + 1 fails with BoundExceeded).
        let max_checks: Vec<ComplianceCheckInput> = (0..MAX_OSCAL_EXPORT_CHECKS)
            .map(|i| ComplianceCheckInput {
                record_id: format!("rec-cap-{i:04}"),
                ..check.clone()
            })
            .collect();
        let cap_bundle = export_oscal_1_2_assessment_results(
            EXPORT_UUID_2,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            &max_checks,
            std::slice::from_ref(&hds_token),
            &AllowAllRevocationChecker,
        )?;
        assert_valid_oscal_1_2_bundle(&cap_bundle, EXPORT_UUID_2, MAX_OSCAL_EXPORT_CHECKS)?;
        let mut over_checks = max_checks;
        over_checks.push(ComplianceCheckInput {
            record_id: "rec-cap-over".to_owned(),
            ..check
        });
        assert_eq!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_3,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                &over_checks,
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::BoundExceeded {
                collection: "checks",
                max: MAX_OSCAL_EXPORT_CHECKS,
                found: MAX_OSCAL_EXPORT_CHECKS + 1,
            })
        );

        // Verify `third_party_prose_redistributable()` reflects both false and true rights records.
        let redist_rights = signed_rights(
            &verifier,
            "rights-hds-redist",
            "hds-referentiel",
            "Explicit redistribution authorization",
            rev,
            Some(TEST_EXPIRY_EPOCH),
            true,
        )?;
        let redist_token = admit_compliance_pack(
            "hds-referentiel",
            Some(&redist_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        assert!(redist_token.third_party_prose_redistributable());
        assert!(!hds_token.third_party_prose_redistributable());

        // Controlled claim vocabulary across all admitted scopes (zero free-text surface).
        for (scope, expected_label) in [
            (
                ControlledClaimScope::FleetWide,
                "fleet-wide technical posture",
            ),
            (
                ControlledClaimScope::ManagedWorkstations,
                "managed workstation fleet",
            ),
            (ControlledClaimScope::ManagedServers, "managed server fleet"),
            (
                ControlledClaimScope::ClinicalEndpoints,
                "clinical endpoint fleet",
            ),
            (
                ControlledClaimScope::ProductionTenant,
                "production tenant scope",
            ),
        ] {
            assert_eq!(scope.as_str(), expected_label);
            let rendered = render_controlled_claim(
                &hds_token,
                &tenant_a(),
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                Some(scope),
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )?;
            assert!(rendered.ends_with(&format!("Scope: {expected_label}.")));
        }
        assert!(
            render_controlled_claim(
                &hds_token,
                &tenant_a(),
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                None,
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn rights_record_binds_version_mode_and_control_manifest_in_both_exporters()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());

        // Mismatched framework_version or distribution_mode fails closed even with valid signature.
        let hds_manifest_digest =
            compute_pack_control_manifest_digest("hds-referentiel", "2.0", &ID_ONLY_CONTROLS)?;
        let wrong_version_rights = signed_rights_with(
            &verifier,
            "rights-hds-wrong-ver",
            None,
            "hds-referentiel",
            "1.1",
            DistributionMode::BuiltInReferenceMapping,
            "ID-only technical reference mapping",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            hds_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&wrong_version_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let wrong_mode_rights = signed_rights_with(
            &verifier,
            "rights-hds-wrong-mode",
            None,
            "hds-referentiel",
            "2.0",
            DistributionMode::BuiltInAuthoritative,
            "ID-only technical reference mapping",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            hds_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&wrong_mode_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Tampering framework_version or distribution_mode invalidates canonical_payload_digest.
        let valid_rights = signed_rights(
            &verifier,
            "rights-hds-manifest",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        let digest_orig = valid_rights.canonical_payload_digest()?;
        let mut tampered_ver = valid_rights.clone();
        tampered_ver.framework_version = "9.9".to_owned();
        assert_ne!(tampered_ver.canonical_payload_digest()?, digest_orig);
        let mut tampered_mode = valid_rights.clone();
        tampered_mode.distribution_mode = DistributionMode::CustomerSuppliedAdapter;
        assert_ne!(tampered_mode.canonical_payload_digest()?, digest_orig);

        // Empty, duplicate, and over-bound pack_controls fail closed.
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&valid_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &[],
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let dup_controls = [
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: None,
            },
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: None,
            },
        ];
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&valid_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &dup_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let over_ids: Vec<String> = (0..=MAX_PACK_CONTROLS)
            .map(|i| format!("HDS-OVER-{i:04}"))
            .collect();
        let over_controls: Vec<PackControlContent<'_>> = over_ids
            .iter()
            .map(|id| PackControlContent {
                control_id: id.as_str(),
                verbatim_third_party_prose: None,
            })
            .collect();
        assert_eq!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&valid_rights),
                &verifier,
                TEST_NOW_EPOCH,
                &over_controls,
            ),
            Err(PolicyError::BoundExceeded {
                collection: "pack_controls",
                max: MAX_PACK_CONTROLS,
                found: MAX_PACK_CONTROLS + 1,
            })
        );

        // Order-independent manifest digest, whitespace normalization, and materialized-control checks.
        let controls_ab = [
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: None,
            },
            PackControlContent {
                control_id: "HDS-2.0-LOG-02",
                verbatim_third_party_prose: Some("   "),
            },
        ];
        let controls_ba = [
            PackControlContent {
                control_id: "HDS-2.0-LOG-02",
                verbatim_third_party_prose: None,
            },
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: None,
            },
        ];
        let ab_rights = signed_rights_for_controls(
            &verifier,
            "rights-hds-ab-manifest",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
            &controls_ab,
        )?;
        let admitted_ab = admit_compliance_pack(
            "hds-referentiel",
            Some(&ab_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &controls_ab,
        )?;
        let admitted_ba = admit_compliance_pack(
            "hds-referentiel",
            Some(&ab_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &controls_ba,
        )?;
        assert_eq!(
            admitted_ab.inspected_control_manifest_digest(),
            admitted_ba.inspected_control_manifest_digest()
        );
        assert!(admitted_ab.contains_control("HDS-2.0-ENC-01"));
        assert!(!admitted_ab.contains_control("HDS-2.0-UNINSPECTED-99"));
        assert!(
            admitted_ab
                .verify_materialized_controls(&controls_ba)
                .is_ok()
        );

        // Materialized controls with injected prose or missing/extra IDs fail manifest verification.
        let injected_prose = [
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: Some("Injected copyrighted prose after admission"),
            },
            PackControlContent {
                control_id: "HDS-2.0-LOG-02",
                verbatim_third_party_prose: None,
            },
        ];
        assert!(matches!(
            admitted_ab.verify_materialized_controls(&injected_prose),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let expected_set: BTreeSet<String> = ["HDS-2.0-ENC-01", "HDS-2.0-LOG-02"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(
            admitted_ab
                .verify_expected_control_manifest(&expected_set)
                .is_ok()
        );
        assert!(matches!(
            admitted_ab.verify_expected_control_manifest(&BTreeSet::new()),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mismatched_set: BTreeSet<String> =
            ["HDS-2.0-ENC-01"].into_iter().map(str::to_owned).collect();
        assert!(matches!(
            admitted_ab.verify_expected_control_manifest(&mismatched_set),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Authoritative prose digest changes when prose bytes change, and rights record binds
        // the exact control manifest digest (rejecting substituted prose under the first record).
        let nist_controls_a = [PackControlContent {
            control_id: "AC-2",
            verbatim_third_party_prose: Some("Original NIST control text."),
        }];
        let nist_controls_b = [PackControlContent {
            control_id: "AC-2",
            verbatim_third_party_prose: Some("Altered NIST control text."),
        }];
        let nist_rights_a = signed_rights_for_controls(
            &verifier,
            "rights-nist-prose-a",
            "nist-800-53",
            "US Government public domain",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            true,
            &nist_controls_a,
        )?;
        let nist_rights_b = signed_rights_for_controls(
            &verifier,
            "rights-nist-prose-b",
            "nist-800-53",
            "US Government public domain",
            rev,
            Some(TEST_EXPIRY_EPOCH),
            true,
            &nist_controls_b,
        )?;
        let nist_a = admit_compliance_pack(
            "nist-800-53",
            Some(&nist_rights_a),
            &verifier,
            TEST_NOW_EPOCH,
            &nist_controls_a,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "nist-800-53",
                Some(&nist_rights_a),
                &verifier,
                TEST_NOW_EPOCH,
                &nist_controls_b,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let nist_b = admit_compliance_pack(
            "nist-800-53",
            Some(&nist_rights_b),
            &verifier,
            TEST_NOW_EPOCH,
            &nist_controls_b,
        )?;
        assert_ne!(
            nist_a.inspected_control_manifest_digest(),
            nist_b.inspected_control_manifest_digest()
        );

        // Both Evidence 0.2 and OSCAL 1.2.3 reject uninspected control_id even under an admitted framework.
        let uninspected_check = ComplianceCheckInput {
            record_id: "rec-uninspected-01".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-uninspected")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-ENC-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-UNINSPECTED-99".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &uninspected_check,
                &admitted_ab,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&uninspected_check),
                std::slice::from_ref(&admitted_ab),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Defense-in-depth: verify_active_at rejects DraftBlockedPendingRightsReview even if status were Admitted.
        static SYNTHETIC_DRAFT_MODE_SPEC: CompliancePackSpec = CompliancePackSpec {
            pack_id: "synthetic-draft-mode",
            framework: "SYNTH",
            framework_version: "1.0",
            distribution_mode: DistributionMode::DraftBlockedPendingRightsReview,
            status: PackStatus::Admitted,
            forbids_software_certification_claim: true,
        };
        let synthetic_token = AdmittedCompliancePack {
            spec: &SYNTHETIC_DRAFT_MODE_SPEC,
            rights_record_id: "rights-synthetic".to_owned(),
            reviewed_by: reviewer()?,
            tenant_id: None,
            issued_at_epoch_seconds: TEST_ISSUED_EPOCH,
            expires_at_epoch_seconds: Some(TEST_EXPIRY_EPOCH),
            third_party_prose_redistributable: false,
            inspected_control_manifest_digest: admitted_ab.inspected_control_manifest_digest(),
            inspected_control_ids: admitted_ab.inspected_control_ids().clone(),
        };
        assert!(matches!(
            synthetic_token.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        static SYNTHETIC_DRAFT_STATUS_SPEC: CompliancePackSpec = CompliancePackSpec {
            pack_id: "synthetic-draft-status",
            framework: "SYNTH",
            framework_version: "1.0",
            distribution_mode: DistributionMode::BuiltInReferenceMapping,
            status: PackStatus::DraftBlocked,
            forbids_software_certification_claim: true,
        };
        assert!(!is_spec_admissible(&SYNTHETIC_DRAFT_MODE_SPEC));
        assert!(!is_spec_admissible(&SYNTHETIC_DRAFT_STATUS_SPEC));

        // Exact MAX_PACK_CONTROLS boundary: MAX_PACK_CONTROLS succeeds, MAX_PACK_CONTROLS + 1 fails closed.
        let exact_ids: Vec<String> = (0..MAX_PACK_CONTROLS)
            .map(|i| format!("CTRL-{i:04}"))
            .collect();
        let exact_controls: Vec<PackControlContent<'_>> = exact_ids
            .iter()
            .map(|id| PackControlContent {
                control_id: id.as_str(),
                verbatim_third_party_prose: None,
            })
            .collect();
        let (_, exact_set, exact_prose) =
            compute_pack_control_manifest("hds-referentiel", "2.0", &exact_controls)?;
        assert_eq!(exact_set.len(), MAX_PACK_CONTROLS);
        assert!(!exact_prose);

        let mut overflow_controls = exact_controls;
        overflow_controls.push(PackControlContent {
            control_id: "CTRL-OVERFLOW",
            verbatim_third_party_prose: None,
        });
        assert!(matches!(
            compute_pack_control_manifest("hds-referentiel", "2.0", &overflow_controls),
            Err(PolicyError::BoundExceeded {
                collection: "pack_controls",
                max: MAX_PACK_CONTROLS,
                found,
            }) if found == MAX_PACK_CONTROLS + 1
        ));
        Ok(())
    }

    #[test]
    fn rights_tenant_scoping_manifest_binding_temporal_bounds_and_mapping_canonicalization()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let tenant_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;

        // Public control manifest digest helper validates pack_id & framework_version.
        assert!(matches!(
            compute_pack_control_manifest_digest("BAD PACK", "8.0", &ID_ONLY_CONTROLS),
            Err(PolicyError::InvalidIdentifier {
                field: "pack_id",
                ..
            })
        ));
        assert!(matches!(
            compute_pack_control_manifest_digest(
                "cis-benchmarks",
                "bad version",
                &ID_ONLY_CONTROLS
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "framework_version",
                ..
            })
        ));
        let cis_controls = [PackControlContent {
            control_id: "CIS-8.0-1.1",
            verbatim_third_party_prose: None,
        }];
        let cis_manifest_digest =
            compute_pack_control_manifest_digest("cis-benchmarks", "8.0", &cis_controls)?;

        // CustomerSuppliedAdapter requires non-nil tenant_id AND finite expires_at_epoch_seconds.
        let cis_missing_tenant = signed_rights_with(
            &verifier,
            "rights-cis-no-tenant",
            None,
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_missing_tenant),
                &verifier,
                TEST_NOW_EPOCH,
                &cis_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let cis_nil_tenant = signed_rights_with(
            &verifier,
            "rights-cis-nil-tenant",
            Some(TenantId::nil()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_nil_tenant),
                &verifier,
                TEST_NOW_EPOCH,
                &cis_controls,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "rights_record.tenant_id",
                ..
            })
        ));

        let cis_no_expiry = signed_rights_with(
            &verifier,
            "rights-cis-no-expiry",
            Some(tenant_a()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            None,
            false,
            cis_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_no_expiry),
                &verifier,
                TEST_NOW_EPOCH,
                &cis_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Temporal validity bounds: issued_at == 0, exp <= issued_at, and now < issued_at fail closed.
        let cis_zero_issued = signed_rights_with(
            &verifier,
            "rights-cis-zero-issued",
            Some(tenant_a()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            0,
            Some(TEST_EXPIRY_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_zero_issued),
                &verifier,
                TEST_NOW_EPOCH,
                &cis_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let cis_equal_expiry = signed_rights_with(
            &verifier,
            "rights-cis-eq-exp",
            Some(tenant_a()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_ISSUED_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_equal_expiry),
                &verifier,
                TEST_ISSUED_EPOCH,
                &cis_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let cis_valid_rights = signed_rights_with(
            &verifier,
            "rights-cis-tenant-a",
            Some(tenant_a()),
            "cis-benchmarks",
            "8.0",
            DistributionMode::CustomerSuppliedAdapter,
            "Customer CIS membership license",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            cis_manifest_digest,
        )?;
        // canonical_payload_digest commits to tenant_id, issued_at_epoch_seconds, and control_manifest_digest.
        let base_digest = cis_valid_rights.canonical_payload_digest()?;
        let mut diff_tenant = cis_valid_rights.clone();
        diff_tenant.tenant_id = Some(tenant_b.clone());
        assert_ne!(diff_tenant.canonical_payload_digest()?, base_digest);
        let mut diff_issued = cis_valid_rights.clone();
        diff_issued.issued_at_epoch_seconds = TEST_ISSUED_EPOCH + 1;
        assert_ne!(diff_issued.canonical_payload_digest()?, base_digest);
        let mut diff_manifest = cis_valid_rights.clone();
        diff_manifest.control_manifest_digest = try_sha256(b"other-manifest")?;
        assert_ne!(diff_manifest.canonical_payload_digest()?, base_digest);

        // Admission before issued_at fails; exact issued_at succeeds.
        assert!(matches!(
            admit_compliance_pack(
                "cis-benchmarks",
                Some(&cis_valid_rights),
                &verifier,
                TEST_ISSUED_EPOCH - 1,
                &cis_controls,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let cis_token_a = admit_compliance_pack(
            "cis-benchmarks",
            Some(&cis_valid_rights),
            &verifier,
            TEST_ISSUED_EPOCH,
            &cis_controls,
        )?;
        assert_eq!(cis_token_a.tenant_id(), Some(&tenant_a()));
        assert_eq!(cis_token_a.issued_at_epoch_seconds(), TEST_ISSUED_EPOCH);
        assert!(cis_token_a.verify_active_at(TEST_ISSUED_EPOCH).is_ok());
        assert!(matches!(
            cis_token_a.verify_active_at(TEST_ISSUED_EPOCH - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(cis_token_a.verify_tenant(&tenant_a()).is_ok());
        assert_eq!(
            cis_token_a.verify_tenant(&tenant_b),
            Err(PolicyError::CrossTenantViolation)
        );
        assert!(matches!(
            cis_token_a.verify_tenant(&TenantId::nil()),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));

        // Both Evidence 0.2 and OSCAL 1.2.3 reject cross-tenant primary AND crosswalk packs.
        let hds_shared = admitted_pack("hds-referentiel", "rights-hds-shared")?;
        assert_eq!(hds_shared.tenant_id(), None);
        assert!(hds_shared.verify_tenant(&tenant_a()).is_ok());
        assert!(hds_shared.verify_tenant(&tenant_b).is_ok());

        let cis_check_a = ComplianceCheckInput {
            record_id: "rec-cis-tenant-a".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-a-01".to_owned(),
            policy_revision_digest: try_sha256(b"cis-rev-1")?,
            pack_id: "cis-benchmarks".to_owned(),
            pack_version: "8.0".to_owned(),
            check_id: "CIS-CHECK-01".to_owned(),
            collected_at_rfc3339: "2026-12-15T10:00:00Z".to_owned(),
            signer: "agent-a-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "CIS".to_owned(),
                framework_version: "8.0".to_owned(),
                control_id: "CIS-8.0-1.1".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };
        assert!(
            project_evidence_02_compliance_assessment(
                &cis_check_a,
                &cis_token_a,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-15T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&cis_check_a),
                std::slice::from_ref(&cis_token_a),
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );

        let cis_check_b = ComplianceCheckInput {
            tenant_id: tenant_b.clone(),
            ..cis_check_a.clone()
        };
        assert_eq!(
            project_evidence_02_compliance_assessment(
                &cis_check_b,
                &cis_token_a,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        assert_eq!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_b.clone(),
                "2026-12-15T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&cis_check_b),
                std::slice::from_ref(&cis_token_a),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        let hds_check_b = ComplianceCheckInput {
            record_id: "rec-hds-crosswalk-b".to_owned(),
            tenant_id: tenant_b,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            ..cis_check_a
        };
        assert_eq!(
            project_evidence_02_compliance_assessment(
                &hds_check_b,
                &hds_shared,
                std::slice::from_ref(&cis_token_a),
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::CrossTenantViolation)
        );

        // Defense-in-depth on AdmittedCompliancePack invariants.
        let Some(cis_spec) = lookup_compliance_pack("cis-benchmarks") else {
            return Err("cis-benchmarks must exist in catalog".into());
        };
        let bad_csa_no_tenant = AdmittedCompliancePack {
            spec: cis_spec,
            rights_record_id: "rights-bad-csa-1".to_owned(),
            reviewed_by: rev,
            tenant_id: None,
            issued_at_epoch_seconds: TEST_ISSUED_EPOCH,
            expires_at_epoch_seconds: Some(TEST_EXPIRY_EPOCH),
            third_party_prose_redistributable: false,
            inspected_control_manifest_digest: cis_manifest_digest,
            inspected_control_ids: cis_token_a.inspected_control_ids().clone(),
        };
        assert!(matches!(
            bad_csa_no_tenant.verify_tenant(&tenant_a()),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let bad_csa_no_expiry = AdmittedCompliancePack {
            tenant_id: Some(tenant_a()),
            expires_at_epoch_seconds: None,
            ..bad_csa_no_tenant.clone()
        };
        assert!(matches!(
            bad_csa_no_expiry.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let bad_zero_issued = AdmittedCompliancePack {
            tenant_id: Some(tenant_a()),
            issued_at_epoch_seconds: 0,
            expires_at_epoch_seconds: Some(TEST_EXPIRY_EPOCH),
            ..bad_csa_no_tenant.clone()
        };
        assert!(matches!(
            bad_zero_issued.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let bad_exp_le_issued = AdmittedCompliancePack {
            tenant_id: Some(tenant_a()),
            issued_at_epoch_seconds: TEST_ISSUED_EPOCH,
            expires_at_epoch_seconds: Some(TEST_ISSUED_EPOCH),
            ..bad_csa_no_tenant
        };
        assert!(matches!(
            bad_exp_le_issued.verify_active_at(TEST_ISSUED_EPOCH - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            bad_exp_le_issued.verify_active_at(TEST_ISSUED_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Control mappings are canonically sorted (permutation-invariant) and duplicates fail
        // closed in both Evidence 0.2 projection and OSCAL 1.2.3 export.
        let hds_multi = admitted_pack("hds-referentiel", "rights-hds-perm")?;
        let anssi_multi = admitted_pack("anssi-guides", "rights-anssi-perm")?;
        let mapping_hds = ControlMapping {
            framework: "HDS".to_owned(),
            framework_version: "2.0".to_owned(),
            control_id: "CTRL-01".to_owned(),
            mapping_version: "1.0".to_owned(),
        };
        let mapping_anssi = ControlMapping {
            framework: "ANSSI".to_owned(),
            framework_version: "2024".to_owned(),
            control_id: "ANSSI-TLS-01".to_owned(),
            mapping_version: "1.0".to_owned(),
        };
        let check_order_a = ComplianceCheckInput {
            record_id: "rec-perm-01".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "host-perm-01".to_owned(),
            check_id: "CHK-PERM-1".to_owned(),
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            policy_revision_digest: Sha256Digest::from_bytes([0x55; 32]),
            collected_at_rfc3339: "2026-12-15T10:00:00Z".to_owned(),
            status: ComplianceCheckStatus::Pass,
            mappings: vec![mapping_hds.clone(), mapping_anssi.clone()],
            signer: "signer-perm".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
        };
        let check_order_b = ComplianceCheckInput {
            mappings: vec![mapping_anssi, mapping_hds.clone()],
            ..check_order_a.clone()
        };
        let ev_a = project_evidence_02_compliance_assessment(
            &check_order_a,
            &hds_multi,
            std::slice::from_ref(&anssi_multi),
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        let ev_b = project_evidence_02_compliance_assessment(
            &check_order_b,
            &hds_multi,
            std::slice::from_ref(&anssi_multi),
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert_eq!(ev_a, ev_b);

        let oscal_perm_a = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-15T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&check_order_a),
            &[hds_multi.clone(), anssi_multi.clone()],
            &AllowAllRevocationChecker,
        )?;
        let oscal_perm_b = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-15T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&check_order_b),
            &[hds_multi.clone(), anssi_multi.clone()],
            &AllowAllRevocationChecker,
        )?;
        assert_eq!(oscal_perm_a, oscal_perm_b);
        assert_valid_oscal_1_2_bundle(&oscal_perm_a, EXPORT_UUID_1, 1)?;

        let dup_check = ComplianceCheckInput {
            mappings: vec![mapping_hds.clone(), mapping_hds],
            ..check_order_a.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &dup_check,
                &hds_multi,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_2,
                tenant_a(),
                "2026-12-15T10:05:00Z",
                TEST_NOW_EPOCH,
                &[dup_check],
                std::slice::from_ref(&hds_multi),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Duplicate pack_id tokens fail closed in both Evidence 0.2 crosswalks and OSCAL exports.
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &check_order_a,
                &hds_multi,
                std::slice::from_ref(&hds_multi),
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(ref msg))
                if msg.contains("duplicate admitted compliance pack")
        ));
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &check_order_a,
                &hds_multi,
                &[anssi_multi.clone(), anssi_multi.clone()],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(ref msg))
                if msg.contains("duplicate admitted compliance pack")
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_2,
                tenant_a(),
                "2026-12-15T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&check_order_a),
                &[hds_multi.clone(), hds_multi.clone(), anssi_multi],
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(ref msg))
                if msg.contains("duplicate admitted compliance pack")
        ));

        // Aggregate MCJ-1 node and string-byte budgets are enforced up front via BoundExceeded.
        let at_nodes = JsonValue::Array(vec![JsonValue::Int(0); MCJ1_MAX_NODES - 1]);
        enforce_oscal_mcj1_budget(&at_nodes)?;
        let over_nodes = JsonValue::Array(vec![JsonValue::Int(0); MCJ1_MAX_NODES]);
        assert_eq!(
            enforce_oscal_mcj1_budget(&over_nodes),
            Err(PolicyError::BoundExceeded {
                collection: "oscal_export_nodes",
                max: MCJ1_MAX_NODES,
                found: MCJ1_MAX_NODES + 1,
            })
        );
        let exact_str = JsonValue::String("a".repeat(MCJ1_MAX_STRING_BYTES));
        enforce_oscal_mcj1_budget(&exact_str)?;
        let over_str = JsonValue::String("a".repeat(MCJ1_MAX_STRING_BYTES + 1));
        assert_eq!(
            enforce_oscal_mcj1_budget(&over_str),
            Err(PolicyError::BoundExceeded {
                collection: "oscal_export_string_bytes",
                max: MCJ1_MAX_STRING_BYTES,
                found: MCJ1_MAX_STRING_BYTES + 1,
            })
        );
        let mut exact_key_obj = BTreeMap::new();
        exact_key_obj.insert("k".repeat(MCJ1_MAX_STRING_BYTES), JsonValue::Null);
        enforce_oscal_mcj1_budget(&JsonValue::Object(exact_key_obj))?;
        let mut over_key_obj = BTreeMap::new();
        over_key_obj.insert("k".repeat(MCJ1_MAX_STRING_BYTES + 1), JsonValue::Null);
        assert_eq!(
            enforce_oscal_mcj1_budget(&JsonValue::Object(over_key_obj)),
            Err(PolicyError::BoundExceeded {
                collection: "oscal_export_string_bytes",
                max: MCJ1_MAX_STRING_BYTES,
                found: MCJ1_MAX_STRING_BYTES + 1,
            })
        );

        // Worst-case long identifiers below/at MAX_OSCAL_EXPORT_CHECKS fail closed with
        // BoundExceeded instead of an opaque MCJ-1 error.
        let long_prefix = "x".repeat(240);
        let heavy_checks: Vec<ComplianceCheckInput> = (0..MAX_OSCAL_EXPORT_CHECKS)
            .map(|idx| ComplianceCheckInput {
                record_id: format!("{long_prefix}-rec-{idx:04}"),
                tenant_id: tenant_a(),
                asset_id: format!("{long_prefix}-ast-{idx:04}"),
                check_id: format!("{long_prefix}-CHK-{idx:04}"),
                pack_id: "hds-referentiel".to_owned(),
                pack_version: "2.0".to_owned(),
                policy_revision_digest: Sha256Digest::from_bytes([0x55; 32]),
                collected_at_rfc3339: "2026-12-15T10:00:00Z".to_owned(),
                status: ComplianceCheckStatus::Pass,
                mappings: vec![ControlMapping {
                    framework: "HDS".to_owned(),
                    framework_version: "2.0".to_owned(),
                    control_id: "CTRL-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                }],
                signer: "signer-perm".to_owned(),
                signature_algorithm: "ml-dsa-65".to_owned(),
            })
            .collect();
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_2,
                tenant_a(),
                "2026-12-15T10:05:00Z",
                TEST_NOW_EPOCH,
                &heavy_checks,
                &[hds_multi],
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::BoundExceeded {
                collection: "oscal_export_string_bytes",
                max: MCJ1_MAX_STRING_BYTES,
                ..
            })
        ));
        Ok(())
    }

    struct DenyListRevocationChecker {
        revoked_records: BTreeSet<String>,
        revoked_reviewers: BTreeSet<String>,
    }

    impl DistributionRightsRevocationChecker for DenyListRevocationChecker {
        fn verify_not_revoked(
            &self,
            rights_record_id: &str,
            _pack_id: &str,
            _tenant_id: Option<&TenantId>,
            reviewed_by: &PrincipalId,
            _now_epoch_seconds: u64,
        ) -> Result<(), PolicyError> {
            if self.revoked_records.contains(rights_record_id) {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "rights record `{rights_record_id}` has been revoked"
                )));
            }
            if self.revoked_reviewers.contains(reviewed_by.as_str()) {
                return Err(PolicyError::ComplianceAdmissionDenied(format!(
                    "rights reviewer `{reviewed_by}` has been revoked"
                )));
            }
            Ok(())
        }
    }

    #[test]
    fn bounded_rights_lifetime_revocation_temporal_consistency_and_content_bound_oscal_uuids()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());

        // Built-in packs require finite expiry bounded to MAX_RIGHTS_TOKEN_LIFETIME_SECS.
        let unbounded_builtin = signed_rights(
            &verifier,
            "rights-hds-unbounded",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            None,
            false,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&unbounded_builtin),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let exact_max_lifetime = signed_rights(
            &verifier,
            "rights-hds-max-ttl",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_ISSUED_EPOCH + MAX_RIGHTS_TOKEN_LIFETIME_SECS),
            false,
        )?;
        let max_ttl_token = admit_compliance_pack(
            "hds-referentiel",
            Some(&exact_max_lifetime),
            &verifier,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        assert!(max_ttl_token.verify_active_at(TEST_NOW_EPOCH).is_ok());

        let over_max_lifetime = signed_rights(
            &verifier,
            "rights-hds-over-ttl",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_ISSUED_EPOCH + MAX_RIGHTS_TOKEN_LIFETIME_SECS + 1),
            false,
        )?;
        assert!(matches!(
            admit_compliance_pack(
                "hds-referentiel",
                Some(&over_max_lifetime),
                &verifier,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let forged_long_ttl = AdmittedCompliancePack {
            expires_at_epoch_seconds: Some(TEST_ISSUED_EPOCH + MAX_RIGHTS_TOKEN_LIFETIME_SECS + 1),
            ..max_ttl_token.clone()
        };
        assert!(matches!(
            forged_long_ttl.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Revocation hook enforcement at both admission and re-use.
        let clean_revocations = DenyListRevocationChecker {
            revoked_records: BTreeSet::new(),
            revoked_reviewers: BTreeSet::new(),
        };
        let admitted_rev = admit_compliance_pack_with_revocation(
            "hds-referentiel",
            Some(&exact_max_lifetime),
            &verifier,
            &clean_revocations,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        assert!(
            admitted_rev
                .verify_active_with_revocation(TEST_NOW_EPOCH, &clean_revocations)
                .is_ok()
        );

        let revoked_record_checker = DenyListRevocationChecker {
            revoked_records: ["rights-hds-max-ttl".to_owned()].into_iter().collect(),
            revoked_reviewers: BTreeSet::new(),
        };
        assert!(matches!(
            admit_compliance_pack_with_revocation(
                "hds-referentiel",
                Some(&exact_max_lifetime),
                &verifier,
                &revoked_record_checker,
                TEST_NOW_EPOCH,
                &ID_ONLY_CONTROLS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            admitted_rev.verify_active_with_revocation(TEST_NOW_EPOCH, &revoked_record_checker),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let revoked_reviewer_checker = DenyListRevocationChecker {
            revoked_records: BTreeSet::new(),
            revoked_reviewers: [rev.as_str().to_owned()].into_iter().collect(),
        };
        assert!(matches!(
            admitted_rev.verify_active_with_revocation(TEST_NOW_EPOCH, &revoked_reviewer_checker),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Temporal consistency & clock-skew bounds in Evidence 0.2 and OSCAL 1.2.3 exports.
        let Some((collected_epoch, collected_nanos)) =
            parse_rfc3339_utc_instant("2026-12-14T10:00:00Z")
        else {
            return Err("valid timestamp must parse".into());
        };
        let Some((generated_epoch, generated_nanos)) =
            parse_rfc3339_utc_instant("2026-12-14T10:05:00Z")
        else {
            return Err("valid timestamp must parse".into());
        };
        assert_eq!(collected_nanos, 0);
        assert_eq!(generated_nanos, 0);
        assert_eq!(generated_epoch - collected_epoch, 300);

        let base_check = ComplianceCheckInput {
            record_id: "rec-temporal-01".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-temporal-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-temporal")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-TEMP-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };
        // Exact skew boundary succeeds; +1s beyond MAX_EVIDENCE_CLOCK_SKEW_SECS fails closed.
        assert!(
            project_evidence_02_compliance_assessment(
                &base_check,
                &admitted_rev,
                &[],
                collected_epoch - MAX_EVIDENCE_CLOCK_SKEW_SECS,
                &clean_revocations,
            )
            .is_ok()
        );
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &base_check,
                &admitted_rev,
                &[],
                collected_epoch - MAX_EVIDENCE_CLOCK_SKEW_SECS - 1,
                &clean_revocations,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                generated_epoch - MAX_EVIDENCE_CLOCK_SKEW_SECS,
                std::slice::from_ref(&base_check),
                std::slice::from_ref(&admitted_rev),
                &clean_revocations,
            )
            .is_ok()
        );
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                generated_epoch - MAX_EVIDENCE_CLOCK_SKEW_SECS - 1,
                std::slice::from_ref(&base_check),
                std::slice::from_ref(&admitted_rev),
                &clean_revocations,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // collected == generated succeeds; collected > generated fails closed.
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:00:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                std::slice::from_ref(&admitted_rev),
                &clean_revocations,
            )
            .is_ok()
        );
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T09:59:59Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                std::slice::from_ref(&admitted_rev),
                &clean_revocations,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Unknown-local-offset `-00:00` rejected on both collected and generated timestamps.
        let neg_zero_check = ComplianceCheckInput {
            collected_at_rfc3339: "2026-12-14T10:00:00-00:00".to_owned(),
            ..base_check.clone()
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &neg_zero_check,
                &admitted_rev,
                &[],
                TEST_NOW_EPOCH,
                &clean_revocations,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "collected_at_rfc3339",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00-00:00",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&base_check),
                std::slice::from_ref(&admitted_rev),
                &clean_revocations,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "generated_at_rfc3339",
                ..
            })
        ));

        // Content-bound OSCAL UUID derivation prevents silent identity aliasing on reused export_id,
        // while keeping inventory subject UUIDs stable across exports.
        let bundle_pass = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&base_check),
            std::slice::from_ref(&admitted_rev),
            &clean_revocations,
        )?;
        let mutated_check = ComplianceCheckInput {
            status: ComplianceCheckStatus::Fail,
            ..base_check
        };
        let bundle_fail = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            std::slice::from_ref(&mutated_check),
            std::slice::from_ref(&admitted_rev),
            &clean_revocations,
        )?;
        assert_valid_oscal_1_2_bundle(&bundle_pass, EXPORT_UUID_1, 1)?;
        assert_valid_oscal_1_2_bundle(&bundle_fail, EXPORT_UUID_1, 1)?;

        type ExtractedOscalUuids = [String; 8];
        let extract_uuids = |bundle: &OscalExportBundle| -> Result<
            ExtractedOscalUuids,
            Box<dyn std::error::Error>,
        > {
            let JsonValue::Object(root) = mcj1::parse(&bundle.canonical_json)? else {
                return Err("ar root object".into());
            };
            let ar = require_json_obj(&root, "assessment-results")?;
            let ar_uuid = require_json_str(ar, "uuid")?.to_owned();
            let JsonValue::Object(res) = &require_json_arr(ar, "results")?[0] else {
                return Err("result object".into());
            };
            let result_uuid = require_json_str(res, "uuid")?.to_owned();
            let JsonValue::Object(obs) = &require_json_arr(res, "observations")?[0] else {
                return Err("obs object".into());
            };
            let obs_uuid = require_json_str(obs, "uuid")?.to_owned();
            let JsonValue::Object(subj) = &require_json_arr(obs, "subjects")?[0] else {
                return Err("subj object".into());
            };
            let subj_uuid = require_json_str(subj, "subject-uuid")?.to_owned();
            let JsonValue::Object(finding) = &require_json_arr(res, "findings")?[0] else {
                return Err("finding object".into());
            };
            let finding_uuid = require_json_str(finding, "uuid")?.to_owned();
            let JsonValue::Object(ap_res) =
                &require_json_arr(require_json_obj(ar, "back-matter")?, "resources")?[0]
            else {
                return Err("ap resource object".into());
            };
            let ap_res_uuid = require_json_str(ap_res, "uuid")?.to_owned();

            let JsonValue::Object(ap_root) = mcj1::parse(&bundle.assessment_plan_canonical_json)?
            else {
                return Err("ap root object".into());
            };
            let ap = require_json_obj(&ap_root, "assessment-plan")?;
            let ap_uuid = require_json_str(ap, "uuid")?.to_owned();
            let JsonValue::Object(ssp_res) =
                &require_json_arr(require_json_obj(ap, "back-matter")?, "resources")?[0]
            else {
                return Err("ssp resource object".into());
            };
            let ssp_res_uuid = require_json_str(ssp_res, "uuid")?.to_owned();
            Ok([
                ar_uuid,
                ap_uuid,
                ssp_res_uuid,
                ap_res_uuid,
                result_uuid,
                obs_uuid,
                finding_uuid,
                subj_uuid,
            ])
        };

        let [ar1, ap1, ssp1, apres1, res1, obs1, fnd1, subj1] = extract_uuids(&bundle_pass)?;
        let [ar2, ap2, ssp2, apres2, res2, obs2, fnd2, subj2] = extract_uuids(&bundle_fail)?;
        assert_ne!(ar1, ar2);
        assert_ne!(ap1, ap2);
        assert_ne!(ssp1, ssp2);
        assert_ne!(apres1, apres2);
        assert_ne!(res1, res2);
        assert_ne!(obs1, obs2);
        assert_ne!(fnd1, fnd2);
        assert_eq!(subj1, subj2);
        Ok(())
    }

    #[test]
    fn downstream_claims_and_exports_enforce_revocation_on_primary_and_crosswalk_packs()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let clean = DenyListRevocationChecker {
            revoked_records: BTreeSet::new(),
            revoked_reviewers: BTreeSet::new(),
        };

        let hds_rights = signed_rights(
            &verifier,
            "rights-hds-rev-check",
            "hds-referentiel",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        let anssi_rights = signed_rights(
            &verifier,
            "rights-anssi-rev-check",
            "anssi-guides",
            "ID-only technical reference mapping",
            rev.clone(),
            Some(TEST_EXPIRY_EPOCH),
            false,
        )?;
        let hds_token = admit_compliance_pack_with_revocation(
            "hds-referentiel",
            Some(&hds_rights),
            &verifier,
            &clean,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;
        let anssi_token = admit_compliance_pack_with_revocation(
            "anssi-guides",
            Some(&anssi_rights),
            &verifier,
            &clean,
            TEST_NOW_EPOCH,
            &ID_ONLY_CONTROLS,
        )?;

        let crosswalk_check = ComplianceCheckInput {
            record_id: "rec-rev-01".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-rev-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-policy")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-REV-01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
            signer: "agent-rev-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![
                ControlMapping {
                    framework: "HDS".to_owned(),
                    framework_version: "2.0".to_owned(),
                    control_id: "HDS-2.0-ENC-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                },
                ControlMapping {
                    framework: "ANSSI".to_owned(),
                    framework_version: "2024".to_owned(),
                    control_id: "ANSSI-TLS-01".to_owned(),
                    mapping_version: "1.0".to_owned(),
                },
            ],
            status: ComplianceCheckStatus::Pass,
        };

        // Baseline succeeds under clean revocation state.
        assert!(
            render_controlled_claim(
                &hds_token,
                &tenant_a(),
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &clean,
            )
            .is_ok()
        );
        assert!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&anssi_token),
                TEST_NOW_EPOCH,
                &clean,
            )
            .is_ok()
        );
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token.clone(), anssi_token.clone()],
                &clean,
            )
            .is_ok()
        );

        // Revoking primary rights record blocks claims, Evidence 0.2, and OSCAL 1.2.3.
        let primary_revoked = DenyListRevocationChecker {
            revoked_records: ["rights-hds-rev-check".to_owned()].into_iter().collect(),
            revoked_reviewers: BTreeSet::new(),
        };
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &tenant_a(),
                PermittedClaimTemplate::TechnicalControlAlignment,
                false,
                None,
                TEST_NOW_EPOCH,
                &primary_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&anssi_token),
                TEST_NOW_EPOCH,
                &primary_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token.clone(), anssi_token.clone()],
                &primary_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Revoking crosswalk pack blocks both Evidence 0.2 and OSCAL 1.2.3 exports even when
        // primary pack remains valid.
        let crosswalk_revoked = DenyListRevocationChecker {
            revoked_records: ["rights-anssi-rev-check".to_owned()].into_iter().collect(),
            revoked_reviewers: BTreeSet::new(),
        };
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&anssi_token),
                TEST_NOW_EPOCH,
                &crosswalk_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token.clone(), anssi_token.clone()],
                &crosswalk_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Withdrawing reviewer authority blocks claims, Evidence 0.2, and OSCAL 1.2.3 exports.
        let reviewer_revoked = DenyListRevocationChecker {
            revoked_records: BTreeSet::new(),
            revoked_reviewers: [rev.as_str().to_owned()].into_iter().collect(),
        };
        assert!(matches!(
            render_controlled_claim(
                &hds_token,
                &tenant_a(),
                PermittedClaimTemplate::AuditEvidenceSupport,
                false,
                None,
                TEST_NOW_EPOCH,
                &reviewer_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &crosswalk_check,
                &hds_token,
                std::slice::from_ref(&anssi_token),
                TEST_NOW_EPOCH,
                &reviewer_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:05:00Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&crosswalk_check),
                &[hds_token, anssi_token],
                &reviewer_revoked,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn subsecond_rfc3339_normalization_and_chronology_enforcement()
    -> Result<(), Box<dyn std::error::Error>> {
        // Fractional digit scaling normalizes 1..=9 digits to exact nanoseconds and preserves
        // UTC offset equivalence.
        let base_instant = parse_rfc3339_utc_instant("2026-12-14T10:00:00.5Z");
        assert_eq!(
            base_instant,
            parse_rfc3339_utc_instant("2026-12-14T10:00:00.500000000Z")
        );
        assert_eq!(
            base_instant,
            parse_rfc3339_utc_instant("2026-12-14T12:00:00.50+02:00")
        );
        let Some((base_secs, base_nanos)) = base_instant else {
            return Err("fractional timestamp must parse".into());
        };
        assert_eq!(base_nanos, 500_000_000);
        assert_eq!(
            parse_rfc3339_utc_instant("2026-12-14T10:00:00.000000001Z"),
            Some((base_secs, 1))
        );
        assert_eq!(
            parse_rfc3339_utc_instant("2026-12-14T10:00:00.999999999Z"),
            Some((base_secs, 999_999_999))
        );
        assert_eq!(
            parse_rfc3339_utc_instant("2026-12-14T10:00:00.0Z"),
            Some((base_secs, 0))
        );

        let hds_token = admitted_pack("hds-referentiel", "rights-hds-subsec")?;
        let rev_subsec_digest = try_sha256(b"rev-subsec")?;
        let make_check = |collected_at: &str| ComplianceCheckInput {
            record_id: "rec-subsec-01".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-subsec-01".to_owned(),
            policy_revision_digest: rev_subsec_digest,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-SUBSEC-01".to_owned(),
            collected_at_rfc3339: collected_at.to_owned(),
            signer: "agent-subsec-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };

        // Reversed same-second fractional instants fail closed in OSCAL export.
        let check_900 = make_check("2026-12-14T10:00:00.900Z");
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:00:00.100Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&check_900),
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Equal instants across different fractional lengths and timezone offsets succeed.
        let check_5 = make_check("2026-12-14T10:00:00.5Z");
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T12:00:00.500000+02:00",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&check_5),
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );

        // Strictly earlier same-second fractional instant succeeds.
        let check_100 = make_check("2026-12-14T10:00:00.100Z");
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:00:00.900Z",
                TEST_NOW_EPOCH,
                std::slice::from_ref(&check_100),
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );

        // Sub-second skew overflow (+1ns past MAX_EVIDENCE_CLOCK_SKEW_SECS) fails closed in both
        // Evidence 0.2 projection and OSCAL 1.2.3 export, whereas .000000000 at exact skew passes.
        let exact_skew_now = base_secs - MAX_EVIDENCE_CLOCK_SKEW_SECS;
        let check_exact_zero = make_check("2026-12-14T10:00:00.000000000Z");
        let check_plus_1ns = make_check("2026-12-14T10:00:00.000000001Z");
        assert!(
            project_evidence_02_compliance_assessment(
                &check_exact_zero,
                &hds_token,
                &[],
                exact_skew_now,
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &check_plus_1ns,
                &hds_token,
                &[],
                exact_skew_now,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:00:00.000000000Z",
                exact_skew_now,
                std::slice::from_ref(&check_exact_zero),
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            )
            .is_ok()
        );
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                EXPORT_UUID_1,
                tenant_a(),
                "2026-12-14T10:00:00.000000001Z",
                exact_skew_now,
                std::slice::from_ref(&check_exact_zero),
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn signed_complete_legal_hold_snapshot_verification_and_arbitration_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let verifier = KeyedLegalHoldSnapshotVerifier::new(attester.clone());
        let other_principal = PrincipalId::parse("user:rogue-attester@example.org")?;
        let tenant_b = TenantId::parse("0196f800-0000-7000-8000-0000000000b2")?;

        let hold_a = LegalHold {
            hold_id: "hold-a".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            issued_by: attester.clone(),
            active: true,
        };
        let hold_b = LegalHold {
            hold_id: "hold-b".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            issued_by: attester.clone(),
            active: false,
        };

        let make_signed = |holds: Vec<LegalHold>,
                           attested_at: u64,
                           expires_at: u64|
         -> Result<LegalHoldSnapshot, PolicyError> {
            let mut snap = LegalHoldSnapshot {
                snapshot_id: "lh-snap-01".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                generation: 1,
                attested_by: attester.clone(),
                attested_at_epoch_seconds: attested_at,
                expires_at_epoch_seconds: expires_at,
                holds,
                signature_bytes: Vec::new(),
            };
            snap.signature_bytes = verifier.sign(&snap)?;
            Ok(snap)
        };

        // Canonical digest is permutation-invariant across hold ordering and commits to all fields.
        let snap_ab = make_signed(
            vec![hold_a.clone(), hold_b.clone()],
            TEST_NOW_EPOCH,
            TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS,
        )?;
        let snap_ba = make_signed(
            vec![hold_b.clone(), hold_a.clone()],
            TEST_NOW_EPOCH,
            TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS,
        )?;
        assert_eq!(
            snap_ab.canonical_payload_digest()?,
            snap_ba.canonical_payload_digest()?
        );

        let verified = verify_legal_hold_snapshot(&snap_ba, &verifier, TEST_NOW_EPOCH)?;
        assert_eq!(verified.snapshot_id(), "lh-snap-01");
        assert_eq!(verified.tenant_id(), &tenant_a());
        assert_eq!(verified.subject_id(), "dataset-audit-2026");
        assert_eq!(verified.attested_by(), &attester);
        assert_eq!(verified.attested_at_epoch_seconds(), TEST_NOW_EPOCH);
        assert_eq!(
            verified.expires_at_epoch_seconds(),
            TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS
        );
        assert_eq!(
            verified.payload_digest(),
            snap_ab.canonical_payload_digest()?
        );
        assert_eq!(verified.holds(), &[hold_a.clone(), hold_b]);

        // Tampering (omitting an active hold to force erasure) breaks signature verification.
        let mut omitted = snap_ab.clone();
        omitted.holds.clear();
        assert!(matches!(
            verify_legal_hold_snapshot(&omitted, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Empty signature fails closed.
        let mut empty_sig = snap_ab.clone();
        empty_sig.signature_bytes.clear();
        assert!(matches!(
            verify_legal_hold_snapshot(&empty_sig, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Unauthorized attester fails closed.
        let mut wrong_attester = snap_ab.clone();
        wrong_attester.attested_by = other_principal;
        assert!(matches!(
            verify_legal_hold_snapshot(&wrong_attester, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Structural validation errors on snapshot_id, tenant_id, subject_id, duplicate holds,
        // cross-tenant/mismatched-subject holds, and MAX_LEGAL_HOLDS_PER_SNAPSHOT bound.
        let mut bad_snap_id = snap_ab.clone();
        bad_snap_id.snapshot_id = "BAD SNAP".to_owned();
        assert!(matches!(
            bad_snap_id.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "snapshot_id",
                ..
            })
        ));
        let mut nil_snap_tenant = snap_ab.clone();
        nil_snap_tenant.tenant_id = TenantId::nil();
        assert!(matches!(
            nil_snap_tenant.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        let mut bad_snap_subj = snap_ab.clone();
        bad_snap_subj.subject_id = "BAD SUBJECT".to_owned();
        assert!(matches!(
            bad_snap_subj.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "subject_id",
                ..
            })
        ));
        let mut dup_hold_snap = snap_ab.clone();
        dup_hold_snap.holds = vec![hold_a.clone(), hold_a.clone()];
        assert!(matches!(
            dup_hold_snap.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut bad_hold_id_snap = snap_ab.clone();
        bad_hold_id_snap.holds = vec![LegalHold {
            hold_id: "BAD HOLD".to_owned(),
            ..hold_a.clone()
        }];
        assert!(matches!(
            bad_hold_id_snap.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "hold_id",
                ..
            })
        ));
        let mut nil_hold_tenant = snap_ab.clone();
        nil_hold_tenant.holds = vec![LegalHold {
            tenant_id: TenantId::nil(),
            ..hold_a.clone()
        }];
        assert!(matches!(
            nil_hold_tenant.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "hold.tenant_id",
                ..
            })
        ));
        let mut cross_tenant_hold = snap_ab.clone();
        cross_tenant_hold.holds = vec![LegalHold {
            tenant_id: tenant_b,
            ..hold_a.clone()
        }];
        assert_eq!(
            cross_tenant_hold.canonical_payload_digest(),
            Err(PolicyError::CrossTenantViolation)
        );
        let mut bad_hold_subj = snap_ab.clone();
        bad_hold_subj.holds = vec![LegalHold {
            subject_id: "BAD SUBJECT".to_owned(),
            ..hold_a.clone()
        }];
        assert!(matches!(
            bad_hold_subj.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "hold.subject_id",
                ..
            })
        ));
        let mut mismatched_hold_subj = snap_ab.clone();
        mismatched_hold_subj.holds = vec![LegalHold {
            subject_id: "other-dataset".to_owned(),
            ..hold_a.clone()
        }];
        assert!(matches!(
            mismatched_hold_subj.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let max_holds: Vec<LegalHold> = (0..MAX_LEGAL_HOLDS_PER_SNAPSHOT)
            .map(|idx| LegalHold {
                hold_id: format!("hold-{idx:04}"),
                ..hold_a.clone()
            })
            .collect();
        let at_cap_snap = make_signed(max_holds.clone(), TEST_NOW_EPOCH, TEST_NOW_EPOCH + 60)?;
        assert!(verify_legal_hold_snapshot(&at_cap_snap, &verifier, TEST_NOW_EPOCH).is_ok());
        let mut over_cap_holds = max_holds;
        over_cap_holds.push(LegalHold {
            hold_id: "hold-overflow".to_owned(),
            ..hold_a
        });
        let mut over_cap_snap = at_cap_snap;
        over_cap_snap.holds = over_cap_holds;
        assert_eq!(
            over_cap_snap.canonical_payload_digest(),
            Err(PolicyError::BoundExceeded {
                collection: "legal_holds",
                max: MAX_LEGAL_HOLDS_PER_SNAPSHOT,
                found: MAX_LEGAL_HOLDS_PER_SNAPSHOT + 1,
            })
        );

        // Validity window boundaries: attested_at == 0, exp <= attested_at, over-TTL, pre-active,
        // and expired snapshots fail closed both at verification and inside arbitration.
        let zero_attested = make_signed(Vec::new(), 0, 60)?;
        assert!(matches!(
            verify_legal_hold_snapshot(&zero_attested, &verifier, 30),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let eq_expiry = make_signed(Vec::new(), TEST_NOW_EPOCH, TEST_NOW_EPOCH)?;
        assert!(matches!(
            verify_legal_hold_snapshot(&eq_expiry, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let over_ttl = make_signed(
            Vec::new(),
            TEST_NOW_EPOCH,
            TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS + 1,
        )?;
        assert!(matches!(
            verify_legal_hold_snapshot(&over_ttl, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_legal_hold_snapshot(&snap_ab, &verifier, TEST_NOW_EPOCH - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_legal_hold_snapshot(
                &snap_ab,
                &verifier,
                TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Defense-in-depth on VerifiedLegalHoldSnapshot::verify_active_at and arbitration expiry.
        let forged_zero = VerifiedLegalHoldSnapshot {
            attested_at_epoch_seconds: 0,
            ..verified.clone()
        };
        assert!(matches!(
            forged_zero.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let forged_eq = VerifiedLegalHoldSnapshot {
            expires_at_epoch_seconds: TEST_NOW_EPOCH,
            ..verified.clone()
        };
        assert!(matches!(
            forged_eq.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let forged_over_ttl = VerifiedLegalHoldSnapshot {
            expires_at_epoch_seconds: TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS + 1,
            ..verified.clone()
        };
        assert!(matches!(
            forged_over_ttl.verify_active_at(TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::from([attester]),
        };
        let obligations = vec![RetentionObligation {
            obligation_id: "short.mutable".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        }];
        let prov_verifier = KeyedRetentionProvenanceVerifier::new(reviewer()?);
        let mut prov_snap = RetentionProvenanceSnapshot {
            snapshot_id: "rp-snap-window".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 1,
            attested_by: reviewer()?,
            record_created_at_epoch_seconds: TEST_NOW_EPOCH - 60 * 86_400,
            attested_at_epoch_seconds: TEST_NOW_EPOCH,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + MAX_RETENTION_PROVENANCE_LIFETIME_SECS,
            obligations,
            signature_bytes: Vec::new(),
        };
        prov_snap.signature_bytes = prov_verifier.sign(&prov_snap)?;
        let prov_verified =
            verify_retention_provenance(&prov_snap, &prov_verifier, TEST_NOW_EPOCH)?;
        let ret_auth = retention_authority_with_snapshot(&prov_verified)?;
        let hold_auth = authority_with_snapshot(&verified)?;
        // Pre-active and expired snapshots fail closed at arbitration time.
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_verified,
                &ret_auth,
                &verified,
                &hold_auth,
                TEST_NOW_EPOCH - 1,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_verified,
                &ret_auth,
                &verified,
                &hold_auth,
                TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Exact start boundary (attested_at_epoch_seconds) and last active second enforce the hold.
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_verified,
                &ret_auth,
                &verified,
                &hold_auth,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-a".to_owned(),
            })
        );
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov_verified,
                &ret_auth,
                &verified,
                &hold_auth,
                TEST_NOW_EPOCH + MAX_LEGAL_HOLD_SNAPSHOT_LIFETIME_SECS - 1,
            ),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-a".to_owned(),
            })
        );
        Ok(())
    }

    #[test]
    fn legal_hold_currentness_supersession_authority_unavailability_and_erasure_fence()
    -> Result<(), Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let hold_verifier = KeyedLegalHoldSnapshotVerifier::new(attester.clone());
        let ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::from([attester.clone()]),
        };
        let prov = verified_retention_provenance(
            tenant_a(),
            "dataset-audit-2026",
            vec![RetentionObligation {
                obligation_id: "short.mutable".to_owned(),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            }],
            60,
        )?;
        let ret_authority = retention_authority_with_snapshot(&prov)?;

        // Generation 1: authentic, unexpired empty legal-hold snapshot.
        let mut snap_gen1 = LegalHoldSnapshot {
            snapshot_id: "lh-gen-1".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 1,
            attested_by: attester.clone(),
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 60,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        snap_gen1.signature_bytes = hold_verifier.sign(&snap_gen1)?;
        let verified_gen1 = verify_legal_hold_snapshot(&snap_gen1, &hold_verifier, TEST_NOW_EPOCH)?;

        // Unavailable/unseeded currentness authority fails closed.
        let empty_authority = InMemoryLegalHoldAuthority::new();
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &ret_authority,
                &verified_gen1,
                &empty_authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let empty_ret_authority = InMemoryRetentionProvenanceAuthority::new();
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &empty_ret_authority,
                &verified_gen1,
                &authority_with_snapshot(&verified_gen1)?,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Seed generation 1: arbitration permits erasure and issues a bound ErasureExecutionFence.
        let mut authority = InMemoryLegalHoldAuthority::new();
        authority.commit_verified_snapshot(&verified_gen1)?;
        let ErasureOutcome::PermittedErasure {
            effective_retention_days,
            execution_fence,
        } = arbitrate_retention_and_erasure(
            &ctx,
            &prov,
            &ret_authority,
            &verified_gen1,
            &authority,
            TEST_NOW_EPOCH,
        )?
        else {
            return Err("expected PermittedErasure on current gen 1".into());
        };
        assert_eq!(effective_retention_days, 30);
        assert_eq!(execution_fence.generation(), 1);
        assert_eq!(execution_fence.snapshot_id(), "lh-gen-1");
        assert_eq!(execution_fence.retention_generation(), 1);
        assert_eq!(execution_fence.retention_snapshot_id(), "rp-snap-test-01");
        execution_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH)?;

        // Generation 2 published concurrently with a new active litigation hold.
        let mut snap_gen2 = LegalHoldSnapshot {
            snapshot_id: "lh-gen-2".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 2,
            attested_by: attester.clone(),
            attested_at_epoch_seconds: TEST_NOW_EPOCH,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            holds: vec![LegalHold {
                hold_id: "hold-concurrent-02".to_owned(),
                tenant_id: tenant_a(),
                subject_id: "dataset-audit-2026".to_owned(),
                issued_by: attester,
                active: true,
            }],
            signature_bytes: Vec::new(),
        };
        snap_gen2.signature_bytes = hold_verifier.sign(&snap_gen2)?;
        let verified_gen2 = verify_legal_hold_snapshot(&snap_gen2, &hold_verifier, TEST_NOW_EPOCH)?;
        authority.commit_verified_snapshot(&verified_gen2)?;

        // Regression: rollback/same-generation commit to authority fails closed.
        assert!(matches!(
            authority.commit_verified_snapshot(&verified_gen1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Authentic unexpired gen 1 snapshot is now superseded and rejected at arbitration.
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &ret_authority,
                &verified_gen1,
                &authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Previously issued ErasureExecutionFence is immediately invalidated by concurrent gen 2!
        assert!(matches!(
            execution_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Arbitrating with current gen 2 blocks erasure with the new hold.
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &ret_authority,
                &verified_gen2,
                &authority,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::BlockedByLegalHold {
                hold_id: "hold-concurrent-02".to_owned(),
            })
        );

        // Erasure-specific legal-hold freshness limit (MAX_ERASURE_LEGAL_HOLD_AGE_SECS = 900s,
        // half-open [attested_at, attested_at + 900)): an empty snapshot attested 899s ago
        // succeeds, while at +1s (900s elapsed) it fails closed even though inside its 24h TTL.
        let mut stale_empty = LegalHoldSnapshot {
            snapshot_id: "lh-gen-3".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 3,
            attested_by: reviewer()?,
            attested_at_epoch_seconds: TEST_NOW_EPOCH - (MAX_ERASURE_LEGAL_HOLD_AGE_SECS - 1),
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        stale_empty.signature_bytes = hold_verifier.sign(&stale_empty)?;
        let verified_gen3 =
            verify_legal_hold_snapshot(&stale_empty, &hold_verifier, TEST_NOW_EPOCH)?;
        authority.commit_verified_snapshot(&verified_gen3)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &ret_authority,
                &verified_gen3,
                &authority,
                TEST_NOW_EPOCH,
            ),
            Ok(ErasureOutcome::PermittedErasure { .. })
        ));
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &prov,
                &ret_authority,
                &verified_gen3,
                &authority,
                TEST_NOW_EPOCH + 1,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn retention_provenance_tampering_expiry_and_future_creation_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let verifier = KeyedRetentionProvenanceVerifier::new(attester.clone());
        let ob = RetentionObligation {
            obligation_id: "gdpr.standard".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        };
        let mut snap = RetentionProvenanceSnapshot {
            snapshot_id: "rp-snap-sec".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            generation: 1,
            attested_by: attester,
            record_created_at_epoch_seconds: TEST_NOW_EPOCH - 40 * 86_400,
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 60,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            obligations: vec![ob.clone()],
            signature_bytes: Vec::new(),
        };
        snap.signature_bytes = verifier.sign(&snap)?;
        let verified = verify_retention_provenance(&snap, &verifier, TEST_NOW_EPOCH)?;
        assert_eq!(verified.derived_record_age_days(TEST_NOW_EPOCH)?, 40);

        // Tampered creation timestamp (forging older record age) fails signature verification.
        let mut forged_age = snap.clone();
        forged_age.record_created_at_epoch_seconds -= 86_400 * 100;
        assert!(matches!(
            verify_retention_provenance(&forged_age, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Record created after attestation epoch fails closed at both canonicalization and
        // verification boundaries.
        let mut future_created = snap.clone();
        future_created.record_created_at_epoch_seconds =
            future_created.attested_at_epoch_seconds + 1;
        assert!(matches!(
            future_created.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_retention_provenance(&future_created, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Duplicate obligation_id and empty obligations fail closed.
        let mut dup_obs = snap.clone();
        dup_obs.obligations = vec![ob.clone(), ob];
        assert!(matches!(
            dup_obs.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut empty_obs = snap.clone();
        empty_obs.obligations.clear();
        assert!(matches!(
            empty_obs.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Cross-tenant and wrong-subject provenance rejected at arbitration.
        let ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-audit-2026".to_owned(),
            authorized_hold_issuers: BTreeSet::from([reviewer()?]),
        };
        let hold_snap = verified_hold_snapshot(tenant_a(), "dataset-audit-2026", Vec::new())?;
        let hold_auth = authority_with_snapshot(&hold_snap)?;
        let tenant_b = TenantId::parse("0196f800-0000-7000-8000-0000000000b2")?;
        let wrong_tenant_prov = verified_retention_provenance(
            tenant_b,
            "dataset-audit-2026",
            snap.obligations.clone(),
            40,
        )?;
        let wrong_tenant_ret_auth = retention_authority_with_snapshot(&wrong_tenant_prov)?;
        assert_eq!(
            arbitrate_retention_and_erasure(
                &ctx,
                &wrong_tenant_prov,
                &wrong_tenant_ret_auth,
                &hold_snap,
                &hold_auth,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        let wrong_subj_prov =
            verified_retention_provenance(tenant_a(), "dataset-other-2026", snap.obligations, 40)?;
        let wrong_subj_ret_auth = retention_authority_with_snapshot(&wrong_subj_prov)?;
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &wrong_subj_prov,
                &wrong_subj_ret_auth,
                &hold_snap,
                &hold_auth,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn compliance_timestamp_canonicalization_and_split_digest_domains()
    -> Result<(), Box<dyn std::error::Error>> {
        let hds_token = admitted_pack("hds-referentiel", "rights-hds-canon")?;
        let rev_canon_digest = try_sha256(b"policy-rev-canon")?;
        let make_check = |ts: &str| ComplianceCheckInput {
            record_id: "rec-canon-001".to_owned(),
            tenant_id: tenant_a(),
            asset_id: "asset-canon-01".to_owned(),
            policy_revision_digest: rev_canon_digest,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "HDS-ENC-01".to_owned(),
            collected_at_rfc3339: ts.to_owned(),
            signer: "agent-canon-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
            status: ComplianceCheckStatus::Pass,
        };

        // `-00:00` ("unknown local offset" per RFC 3339 §4.3) is rejected fail-closed.
        let neg_zero_check = make_check("2026-12-14T10:00:00-00:00");
        assert!(matches!(
            project_evidence_02_compliance_assessment(
                &neg_zero_check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "collected_at_rfc3339",
                ..
            })
        ));
        assert!(matches!(
            export_oscal_1_2_assessment_results(
                "22222222-2222-4222-8222-222222222222",
                tenant_a(),
                "2026-12-14T10:00:00-00:00",
                TEST_NOW_EPOCH,
                &[make_check("2026-12-14T10:00:00Z")],
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "generated_at_rfc3339",
                ..
            })
        ));

        // Equivalent instant across Z, +00:00, +02:00, -05:00, and trailing zero fractional digits
        // canonicalizes to byte-identical Evidence 0.2 and OSCAL 1.2 outputs and digests.
        let spellings = [
            "2026-12-14T10:00:00Z",
            "2026-12-14T10:00:00+00:00",
            "2026-12-14T12:00:00+02:00",
            "2026-12-14T05:00:00-05:00",
            "2026-12-14T10:00:00.000000000Z",
        ];
        let mut baseline_ev: Option<(String, Vec<u8>)> = None;
        let mut baseline_oscal: Option<(String, Sha256Digest, String, Sha256Digest)> = None;
        for ts in spellings {
            let check = make_check(ts);
            let ev = project_evidence_02_compliance_assessment(
                &check,
                &hds_token,
                &[],
                TEST_NOW_EPOCH,
                &AllowAllRevocationChecker,
            )?;
            let ev_json = ev.unsigned_record().to_canonical_string()?;
            assert!(ev_json.contains("\"2026-12-14T10:00:00Z\""));
            let oscal = export_oscal_1_2_assessment_results(
                "22222222-2222-4222-8222-222222222222",
                tenant_a(),
                ts,
                TEST_NOW_EPOCH,
                &[check],
                std::slice::from_ref(&hds_token),
                &AllowAllRevocationChecker,
            )?;
            assert!(oscal.canonical_json.contains("\"2026-12-14T10:00:00Z\""));
            if let Some((ref b_json, ref b_payload)) = baseline_ev {
                assert_eq!(&ev_json, b_json);
                assert_eq!(ev.signing_payload(), b_payload.as_slice());
            } else {
                baseline_ev = Some((ev_json, ev.signing_payload().to_vec()));
            }
            if let Some((ref b_json, b_digest, ref b_plan_json, b_plan_digest)) = baseline_oscal {
                assert_eq!(&oscal.canonical_json, b_json);
                assert_eq!(oscal.digest, b_digest);
                assert_eq!(&oscal.assessment_plan_canonical_json, b_plan_json);
                assert_eq!(oscal.assessment_plan_digest, b_plan_digest);
            } else {
                baseline_oscal = Some((
                    oscal.canonical_json,
                    oscal.digest,
                    oscal.assessment_plan_canonical_json,
                    oscal.assessment_plan_digest,
                ));
            }
        }

        // Non-zero sub-second digits preserve minimal precision without trailing zeros.
        let frac_check = make_check("2026-12-14T10:00:00.250000Z");
        let frac_ev = project_evidence_02_compliance_assessment(
            &frac_check,
            &hds_token,
            &[],
            TEST_NOW_EPOCH,
            &AllowAllRevocationChecker,
        )?;
        assert!(
            frac_ev
                .unsigned_record()
                .to_canonical_string()?
                .contains("\"2026-12-14T10:00:00.25Z\"")
        );

        // Verify the three compliance digest domain tags are pairwise distinct.
        let tags = [
            munio_contracts::digest::DOMAIN_POLICY_COMPLIANCE_CHECK_CONTENT_SHA256_TAG,
            munio_contracts::digest::DOMAIN_POLICY_COMPLIANCE_EXPORT_CONTENT_SHA256_TAG,
            munio_contracts::digest::DOMAIN_POLICY_COMPLIANCE_EXPORT_SHA256_TAG,
        ];
        assert_ne!(tags[0], tags[1]);
        assert_ne!(tags[1], tags[2]);
        assert_ne!(tags[0], tags[2]);
        Ok(())
    }

    #[test]
    fn retention_provenance_validation_accessors_and_erasure_fence_expiry_cover_all_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let attester = reviewer()?;
        let verifier = KeyedRetentionProvenanceVerifier::new(attester.clone());
        let ob = RetentionObligation {
            obligation_id: "gdpr.retention".to_owned(),
            framework: "GDPR".to_owned(),
            min_retention_days: 30,
            audit_immutable: false,
        };
        let mut valid = RetentionProvenanceSnapshot {
            snapshot_id: "rp-bounds-01".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            generation: 1,
            record_created_at_epoch_seconds: TEST_NOW_EPOCH - 40 * 86_400,
            obligations: vec![ob.clone()],
            attested_by: attester.clone(),
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 10,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            signature_bytes: Vec::new(),
        };
        valid.signature_bytes = verifier.sign(&valid)?;
        let expected_digest = valid.canonical_payload_digest()?;
        let verified = verify_retention_provenance(&valid, &verifier, TEST_NOW_EPOCH)?;

        // Exercise all VerifiedRetentionProvenance accessors.
        assert_eq!(verified.snapshot_id(), "rp-bounds-01");
        assert_eq!(verified.generation(), 1);
        assert_eq!(verified.attested_by(), &attester);
        assert_eq!(
            verified.record_created_at_epoch_seconds(),
            valid.record_created_at_epoch_seconds
        );
        assert_eq!(
            verified.attested_at_epoch_seconds(),
            valid.attested_at_epoch_seconds
        );
        assert_eq!(
            verified.expires_at_epoch_seconds(),
            valid.expires_at_epoch_seconds
        );
        assert_eq!(verified.payload_digest(), expected_digest);

        // verify_active_at and derived_record_age_days fail closed outside valid window.
        assert!(matches!(
            verified.verify_active_at(valid.attested_at_epoch_seconds - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verified.verify_active_at(valid.expires_at_epoch_seconds),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verified.derived_record_age_days(valid.record_created_at_epoch_seconds - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Snapshot canonical validation rejects malformed identifiers, timestamps, bounds, and
        // obligation invariants.
        let mut bad_snap_id = valid.clone();
        bad_snap_id.snapshot_id = "BAD SNAP".to_owned();
        assert!(matches!(
            bad_snap_id.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "snapshot_id",
                ..
            })
        ));
        let mut nil_tenant = valid.clone();
        nil_tenant.tenant_id = TenantId::nil();
        assert!(matches!(
            nil_tenant.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        let mut bad_subject = valid.clone();
        bad_subject.subject_id = "BAD SUBJ".to_owned();
        assert!(matches!(
            bad_subject.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "subject_id",
                ..
            })
        ));
        let mut zero_gen = valid.clone();
        zero_gen.generation = 0;
        assert!(matches!(
            zero_gen.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_retention_provenance(&zero_gen, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut zero_created = valid.clone();
        zero_created.record_created_at_epoch_seconds = 0;
        assert!(matches!(
            zero_created.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut zero_attested = valid.clone();
        zero_attested.attested_at_epoch_seconds = 0;
        assert!(matches!(
            zero_attested.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut inverted_ttl = valid.clone();
        inverted_ttl.expires_at_epoch_seconds = inverted_ttl.attested_at_epoch_seconds;
        inverted_ttl.signature_bytes = verifier.sign(&inverted_ttl)?;
        assert!(matches!(
            verify_retention_provenance(&inverted_ttl, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut too_many = valid.clone();
        too_many.obligations = (0..=MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT)
            .map(|i| RetentionObligation {
                obligation_id: format!("ob-{i:04}"),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            })
            .collect();
        assert!(matches!(
            too_many.canonical_payload_digest(),
            Err(PolicyError::BoundExceeded { .. })
        ));
        let mut bad_ob_id = valid.clone();
        bad_ob_id.obligations[0].obligation_id = "BAD OB".to_owned();
        assert!(matches!(
            bad_ob_id.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "obligation_id",
                ..
            })
        ));
        let mut bad_fw = valid.clone();
        bad_fw.obligations[0].framework = "BAD FW".to_owned();
        assert!(matches!(
            bad_fw.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "obligation.framework",
                ..
            })
        ));
        let mut zero_days = valid.clone();
        zero_days.obligations[0].min_retention_days = 0;
        assert!(matches!(
            zero_days.canonical_payload_digest(),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // verify_retention_provenance rejects unsigned, excessive TTL, pre-attestation, and expired.
        let mut unsigned = valid.clone();
        unsigned.signature_bytes.clear();
        assert!(matches!(
            verify_retention_provenance(&unsigned, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut over_ttl = valid.clone();
        over_ttl.expires_at_epoch_seconds =
            over_ttl.attested_at_epoch_seconds + MAX_RETENTION_PROVENANCE_LIFETIME_SECS + 1;
        over_ttl.signature_bytes = verifier.sign(&over_ttl)?;
        assert!(matches!(
            verify_retention_provenance(&over_ttl, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_retention_provenance(&valid, &verifier, valid.attested_at_epoch_seconds - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            verify_retention_provenance(&valid, &verifier, valid.expires_at_epoch_seconds),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Exact boundary: record_created_at == attested_at and exact MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT succeed.
        let mut created_eq_attested = valid.clone();
        created_eq_attested.record_created_at_epoch_seconds =
            created_eq_attested.attested_at_epoch_seconds;
        created_eq_attested.signature_bytes = verifier.sign(&created_eq_attested)?;
        let _ = created_eq_attested.canonical_payload_digest()?;
        let _ = verify_retention_provenance(&created_eq_attested, &verifier, TEST_NOW_EPOCH)?;

        let mut created_after_attested = valid.clone();
        created_after_attested.record_created_at_epoch_seconds =
            created_after_attested.attested_at_epoch_seconds + 2;
        created_after_attested.signature_bytes = vec![1_u8];
        assert!(matches!(
            verify_retention_provenance(&created_after_attested, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let mut zero_created_verify = valid.clone();
        zero_created_verify.record_created_at_epoch_seconds = 0;
        zero_created_verify.signature_bytes = vec![1_u8];
        assert!(matches!(
            verify_retention_provenance(&zero_created_verify, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let mut zero_attested_verify = valid.clone();
        zero_attested_verify.attested_at_epoch_seconds = 0;
        zero_attested_verify.signature_bytes = vec![1_u8];
        assert!(matches!(
            verify_retention_provenance(&zero_attested_verify, &verifier, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        let mut exact_max_obligations = valid.clone();
        exact_max_obligations.obligations = (0..MAX_RETENTION_OBLIGATIONS_PER_SNAPSHOT)
            .map(|i| RetentionObligation {
                obligation_id: format!("ob-{i:04}"),
                framework: "GDPR".to_owned(),
                min_retention_days: 30,
                audit_immutable: false,
            })
            .collect();
        let _ = exact_max_obligations.canonical_payload_digest()?;

        // ErasureExecutionFence rejects clock outside [arbitrated_at, valid_until) and
        // missing/mismatched authority records.
        let hold_verifier = KeyedLegalHoldSnapshotVerifier::new(attester.clone());
        let mut hold_snap = LegalHoldSnapshot {
            snapshot_id: "lh-fence-exp".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            generation: 2,
            attested_by: attester.clone(),
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 10,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            holds: Vec::new(),
            signature_bytes: Vec::new(),
        };
        hold_snap.signature_bytes = hold_verifier.sign(&hold_snap)?;
        let verified_hold = verify_legal_hold_snapshot(&hold_snap, &hold_verifier, TEST_NOW_EPOCH)?;
        let mut authority = InMemoryLegalHoldAuthority::new();
        authority.commit_verified_snapshot(&verified_hold)?;
        let mut ret_authority = InMemoryRetentionProvenanceAuthority::new();
        ret_authority.commit_verified_snapshot(&verified)?;
        let ctx = ErasureArbitrationContext {
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            authorized_hold_issuers: BTreeSet::from([attester.clone()]),
        };
        let ErasureOutcome::PermittedErasure {
            execution_fence, ..
        } = arbitrate_retention_and_erasure(
            &ctx,
            &verified,
            &ret_authority,
            &verified_hold,
            &authority,
            TEST_NOW_EPOCH,
        )?
        else {
            return Err("expected PermittedErasure".into());
        };
        assert_eq!(execution_fence.generation(), 2);
        assert_eq!(execution_fence.retention_generation(), 1);
        assert_eq!(execution_fence.retention_snapshot_id(), "rp-bounds-01");
        assert_eq!(
            execution_fence.retention_payload_digest(),
            verified.payload_digest()
        );
        assert_eq!(
            execution_fence.arbitrated_at_epoch_seconds(),
            TEST_NOW_EPOCH
        );
        execution_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH + 1)?;
        assert!(matches!(
            execution_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            execution_fence.verify_before_erasure(
                &authority,
                &ret_authority,
                execution_fence.valid_until_epoch_seconds(),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // Retention expiry shorter than both legal-hold expiry and legal-hold freshness deadline
        // strictly caps ErasureExecutionFence::valid_until_epoch_seconds and fails closed at/after
        // retention_expires with deadline diagnostics.
        let retention_expires = TEST_NOW_EPOCH + 120;
        let mut short_ret_snap = RetentionProvenanceSnapshot {
            snapshot_id: "rp-bounds-short-02".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            generation: 2,
            record_created_at_epoch_seconds: TEST_NOW_EPOCH - 40 * 86_400,
            obligations: vec![ob.clone()],
            attested_by: attester.clone(),
            attested_at_epoch_seconds: TEST_NOW_EPOCH - 10,
            expires_at_epoch_seconds: retention_expires,
            signature_bytes: Vec::new(),
        };
        short_ret_snap.signature_bytes = verifier.sign(&short_ret_snap)?;
        let verified_short_ret =
            verify_retention_provenance(&short_ret_snap, &verifier, TEST_NOW_EPOCH)?;
        ret_authority.commit_verified_snapshot(&verified_short_ret)?;
        // Rollback / same-generation commit to retention authority fails closed.
        assert!(matches!(
            ret_authority.commit_verified_snapshot(&verified),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            ret_authority.commit_verified_snapshot(&verified_short_ret),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Previously issued fence from retention generation 1 is immediately invalidated!
        assert!(matches!(
            execution_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Superseded retention generation 1 is rejected at arbitration time!
        assert!(matches!(
            arbitrate_retention_and_erasure(
                &ctx,
                &verified,
                &ret_authority,
                &verified_hold,
                &authority,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Current retention generation 2 produces a fence capped strictly by retention_expires.
        let ErasureOutcome::PermittedErasure {
            execution_fence: short_fence,
            ..
        } = arbitrate_retention_and_erasure(
            &ctx,
            &verified_short_ret,
            &ret_authority,
            &verified_hold,
            &authority,
            TEST_NOW_EPOCH,
        )?
        else {
            return Err("expected PermittedErasure for short retention TTL".into());
        };
        assert_eq!(short_fence.valid_until_epoch_seconds(), retention_expires);
        assert_eq!(
            short_fence.retention_expires_at_epoch_seconds(),
            retention_expires
        );
        assert!(short_fence.legal_hold_expires_at_epoch_seconds() > retention_expires);
        assert!(short_fence.legal_hold_freshness_deadline_epoch_seconds() > retention_expires);
        short_fence.verify_before_erasure(&authority, &ret_authority, retention_expires - 1)?;
        for expired_ts in [retention_expires, retention_expires + 1] {
            let err = short_fence.verify_before_erasure(&authority, &ret_authority, expired_ts);
            match err {
                Err(PolicyError::ComplianceAdmissionDenied(msg)) => {
                    assert!(msg.contains("retention_expires"));
                    assert!(msg.contains("legal_hold_expires"));
                    assert!(msg.contains("legal_hold_freshness_deadline"));
                }
                other => {
                    return Err(format!("expected ComplianceAdmissionDenied, got {other:?}").into());
                }
            }
        }
        // Advancing retention provenance to generation 3 with stricter obligation invalidates
        // short_fence immediately even before retention_expires.
        let mut strict_ret_snap = RetentionProvenanceSnapshot {
            snapshot_id: "rp-bounds-strict-03".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            generation: 3,
            record_created_at_epoch_seconds: TEST_NOW_EPOCH - 40 * 86_400,
            obligations: vec![RetentionObligation {
                obligation_id: "hds.strict".to_owned(),
                framework: "HDS".to_owned(),
                min_retention_days: 3650,
                audit_immutable: true,
            }],
            attested_by: attester,
            attested_at_epoch_seconds: TEST_NOW_EPOCH,
            expires_at_epoch_seconds: TEST_NOW_EPOCH + 3_600,
            signature_bytes: Vec::new(),
        };
        strict_ret_snap.signature_bytes = verifier.sign(&strict_ret_snap)?;
        let verified_strict_ret =
            verify_retention_provenance(&strict_ret_snap, &verifier, TEST_NOW_EPOCH)?;
        ret_authority.commit_verified_snapshot(&verified_strict_ret)?;
        assert!(matches!(
            short_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let pseudo_strict = arbitrate_retention_and_erasure(
            &ctx,
            &verified_strict_ret,
            &ret_authority,
            &verified_hold,
            &authority,
            TEST_NOW_EPOCH,
        )?;
        let pseudo_fence = match pseudo_strict {
            ErasureOutcome::PseudonymizeOnly {
                effective_retention_days,
                governing_obligation_id,
                immutability_obligation_id,
                execution_fence,
            } => {
                assert_eq!(effective_retention_days, 3650);
                assert_eq!(governing_obligation_id, "hds.strict");
                assert_eq!(immutability_obligation_id.as_deref(), Some("hds.strict"));
                execution_fence
            }
            other => {
                return Err(format!("expected PseudonymizeOnly, got {other:?}").into());
            }
        };
        // PseudonymizeOnly fence verifies while both anchors remain current and unexpired.
        assert!(
            pseudo_fence
                .verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH)
                .is_ok()
        );
        // Expiry invalidates the PseudonymizeOnly fence fail-closed.
        assert!(matches!(
            pseudo_fence.verify_before_erasure(
                &authority,
                &ret_authority,
                pseudo_fence.valid_until_epoch_seconds(),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Post-arbitration legal-hold generation advance invalidates the PseudonymizeOnly fence
        // before pseudonymization can run on a newly held subject.
        let mut hold_snap_gen2 = hold_snap.clone();
        hold_snap_gen2.snapshot_id = "lh-bounds-03".to_owned();
        hold_snap_gen2.generation = hold_snap.generation + 1;
        hold_snap_gen2.holds = vec![LegalHold {
            hold_id: "hold-post-arb-01".to_owned(),
            tenant_id: tenant_a(),
            subject_id: "dataset-bounds-01".to_owned(),
            issued_by: PrincipalId::parse("legal-counsel-01")?,
            active: true,
        }];
        hold_snap_gen2.signature_bytes = hold_verifier.sign(&hold_snap_gen2)?;
        let verified_hold_gen2 =
            verify_legal_hold_snapshot(&hold_snap_gen2, &hold_verifier, TEST_NOW_EPOCH)?;
        authority.commit_verified_snapshot(&verified_hold_gen2)?;
        assert!(matches!(
            pseudo_fence.verify_before_erasure(&authority, &ret_authority, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Retention provenance advancing also invalidates a PseudonymizeOnly fence even if the
        // legal-hold authority stays at generation 1.
        let mut fresh_hold_auth = InMemoryLegalHoldAuthority::new();
        fresh_hold_auth.commit_verified_snapshot(&verified_hold)?;
        let mut ret_snap_gen4 = strict_ret_snap.clone();
        ret_snap_gen4.snapshot_id = "rp-bounds-strict-04".to_owned();
        ret_snap_gen4.generation = 4;
        ret_snap_gen4.signature_bytes = verifier.sign(&ret_snap_gen4)?;
        let verified_ret_gen4 =
            verify_retention_provenance(&ret_snap_gen4, &verifier, TEST_NOW_EPOCH)?;
        ret_authority.commit_verified_snapshot(&verified_ret_gen4)?;
        assert!(matches!(
            pseudo_fence.verify_before_erasure(&fresh_hold_auth, &ret_authority, TEST_NOW_EPOCH),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        // Restore generation 1 hold authority so subsequent direct anchor tests below remain unaffected.
        let authority = fresh_hold_auth;

        // Direct InMemoryRetentionProvenanceAuthority::verify_erasure_fence_retention per-field checks.
        let mut ret_auth_for_gen1 = InMemoryRetentionProvenanceAuthority::new();
        ret_auth_for_gen1.commit_verified_snapshot(&verified)?;
        let ret_key = (tenant_a(), "dataset-bounds-01".to_owned());
        let base_ret_anchor = ret_auth_for_gen1
            .load_current_retention_provenance_anchor(&tenant_a(), "dataset-bounds-01")?;
        for (mutated, expected_cross_tenant) in [
            (
                RetentionProvenanceCurrentnessAnchor {
                    tenant_id: TenantId::parse("22222222-2222-4222-8222-222222222222")?,
                    ..base_ret_anchor.clone()
                },
                true,
            ),
            (
                RetentionProvenanceCurrentnessAnchor {
                    subject_id: "dataset-other".to_owned(),
                    ..base_ret_anchor.clone()
                },
                false,
            ),
            (
                RetentionProvenanceCurrentnessAnchor {
                    generation: base_ret_anchor.generation + 1,
                    ..base_ret_anchor.clone()
                },
                false,
            ),
            (
                RetentionProvenanceCurrentnessAnchor {
                    snapshot_id: "rp-fence-other".to_owned(),
                    ..base_ret_anchor.clone()
                },
                false,
            ),
            (
                RetentionProvenanceCurrentnessAnchor {
                    payload_digest: Sha256Digest::from_bytes([0xee; 32]),
                    ..base_ret_anchor.clone()
                },
                false,
            ),
        ] {
            let mut tampered_ret = InMemoryRetentionProvenanceAuthority::new();
            tampered_ret.anchors.insert(ret_key.clone(), mutated);
            let res = tampered_ret.verify_erasure_fence_retention(&execution_fence, TEST_NOW_EPOCH);
            if expected_cross_tenant {
                assert!(matches!(res, Err(PolicyError::CrossTenantViolation)));
            } else {
                assert!(matches!(
                    res,
                    Err(PolicyError::ComplianceAdmissionDenied(_))
                ));
            }
        }
        // Custom RetentionProvenanceCurrentnessAuthority returning tampered anchors fails closed
        // at arbitrate_retention_and_erasure.
        struct FixedRetAnchorAuthority(RetentionProvenanceCurrentnessAnchor);
        impl RetentionProvenanceCurrentnessAuthority for FixedRetAnchorAuthority {
            fn load_current_retention_provenance_anchor(
                &self,
                _tenant_id: &TenantId,
                _subject_id: &str,
            ) -> Result<RetentionProvenanceCurrentnessAnchor, PolicyError> {
                Ok(self.0.clone())
            }
            fn verify_erasure_fence_retention(
                &self,
                _fence: &ErasureExecutionFence,
                _now_epoch_seconds: u64,
            ) -> Result<(), PolicyError> {
                Ok(())
            }
        }
        for bad_ret_anchor in [
            RetentionProvenanceCurrentnessAnchor {
                subject_id: "dataset-wrong".to_owned(),
                ..base_ret_anchor.clone()
            },
            RetentionProvenanceCurrentnessAnchor {
                generation: 0,
                ..base_ret_anchor.clone()
            },
            RetentionProvenanceCurrentnessAnchor {
                generation: base_ret_anchor.generation + 1,
                ..base_ret_anchor.clone()
            },
            RetentionProvenanceCurrentnessAnchor {
                snapshot_id: "rp-wrong-id".to_owned(),
                ..base_ret_anchor.clone()
            },
            RetentionProvenanceCurrentnessAnchor {
                payload_digest: Sha256Digest::from_bytes([0xcc; 32]),
                ..base_ret_anchor
            },
        ] {
            let mock_ret = FixedRetAnchorAuthority(bad_ret_anchor);
            assert!(matches!(
                arbitrate_retention_and_erasure(
                    &ctx,
                    &verified,
                    &mock_ret,
                    &verified_hold,
                    &authority,
                    TEST_NOW_EPOCH,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        // Direct InMemoryLegalHoldAuthority::verify_erasure_fence boundary & per-field checks.
        authority.verify_erasure_fence(&execution_fence, TEST_NOW_EPOCH + 1)?;
        assert!(matches!(
            authority.verify_erasure_fence(&execution_fence, TEST_NOW_EPOCH - 1),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            authority.verify_erasure_fence(
                &execution_fence,
                execution_fence.valid_until_epoch_seconds(),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let key = (tenant_a(), "dataset-bounds-01".to_owned());
        let base_anchor =
            authority.load_current_legal_hold_anchor(&tenant_a(), "dataset-bounds-01")?;
        for (mutated, expected_cross_tenant) in [
            (
                LegalHoldCurrentnessAnchor {
                    tenant_id: TenantId::parse("22222222-2222-4222-8222-222222222222")?,
                    ..base_anchor.clone()
                },
                true,
            ),
            (
                LegalHoldCurrentnessAnchor {
                    subject_id: "dataset-other".to_owned(),
                    ..base_anchor.clone()
                },
                false,
            ),
            (
                LegalHoldCurrentnessAnchor {
                    generation: base_anchor.generation + 1,
                    ..base_anchor.clone()
                },
                false,
            ),
            (
                LegalHoldCurrentnessAnchor {
                    snapshot_id: "lh-fence-other".to_owned(),
                    ..base_anchor.clone()
                },
                false,
            ),
            (
                LegalHoldCurrentnessAnchor {
                    payload_digest: Sha256Digest::from_bytes([0xee; 32]),
                    ..base_anchor.clone()
                },
                false,
            ),
        ] {
            let mut tampered_authority = InMemoryLegalHoldAuthority::new();
            tampered_authority.anchors.insert(key.clone(), mutated);
            let res = tampered_authority.verify_erasure_fence(&execution_fence, TEST_NOW_EPOCH);
            if expected_cross_tenant {
                assert!(matches!(res, Err(PolicyError::CrossTenantViolation)));
            } else {
                assert!(matches!(
                    res,
                    Err(PolicyError::ComplianceAdmissionDenied(_))
                ));
            }
        }

        // Direct arbitrate_retention_and_erasure checks against a custom LegalHoldCurrentnessAuthority
        // mutating one anchor field at a time.
        struct FixedAnchorAuthority(LegalHoldCurrentnessAnchor);
        impl LegalHoldCurrentnessAuthority for FixedAnchorAuthority {
            fn load_current_legal_hold_anchor(
                &self,
                _tenant_id: &TenantId,
                _subject_id: &str,
            ) -> Result<LegalHoldCurrentnessAnchor, PolicyError> {
                Ok(self.0.clone())
            }
            fn verify_erasure_fence(
                &self,
                _fence: &ErasureExecutionFence,
                _now_epoch_seconds: u64,
            ) -> Result<(), PolicyError> {
                Ok(())
            }
        }
        for bad_anchor in [
            LegalHoldCurrentnessAnchor {
                subject_id: "dataset-wrong".to_owned(),
                ..base_anchor.clone()
            },
            LegalHoldCurrentnessAnchor {
                generation: 0,
                ..base_anchor.clone()
            },
            LegalHoldCurrentnessAnchor {
                generation: base_anchor.generation + 1,
                ..base_anchor.clone()
            },
            LegalHoldCurrentnessAnchor {
                snapshot_id: "lh-wrong-id".to_owned(),
                ..base_anchor.clone()
            },
            LegalHoldCurrentnessAnchor {
                payload_digest: Sha256Digest::from_bytes([0xcc; 32]),
                ..base_anchor
            },
        ] {
            let mock_auth = FixedAnchorAuthority(bad_anchor);
            assert!(matches!(
                arbitrate_retention_and_erasure(
                    &ctx,
                    &verified,
                    &ret_auth_for_gen1,
                    &verified_hold,
                    &mock_auth,
                    TEST_NOW_EPOCH,
                ),
                Err(PolicyError::ComplianceAdmissionDenied(_))
            ));
        }

        let empty_authority = InMemoryLegalHoldAuthority::new();
        assert!(matches!(
            execution_fence.verify_before_erasure(
                &empty_authority,
                &ret_auth_for_gen1,
                TEST_NOW_EPOCH,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        let empty_ret_authority = InMemoryRetentionProvenanceAuthority::new();
        assert!(matches!(
            execution_fence
                .verify_before_erasure(&authority, &empty_ret_authority, TEST_NOW_EPOCH,),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(
            ret_auth_for_gen1
                .verify_erasure_fence_retention(
                    &execution_fence,
                    execution_fence.arbitrated_at_epoch_seconds(),
                )
                .is_ok()
        );
        assert!(matches!(
            ret_auth_for_gen1.verify_erasure_fence_retention(
                &execution_fence,
                execution_fence.arbitrated_at_epoch_seconds() - 1,
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));
        assert!(matches!(
            ret_auth_for_gen1.verify_erasure_fence_retention(
                &execution_fence,
                execution_fence.valid_until_epoch_seconds(),
            ),
            Err(PolicyError::ComplianceAdmissionDenied(_))
        ));

        // RFC 3339 civil-date and time-of-day boundary checks (era/century leap boundaries,
        // February mp >= 10 branch, non-zero hour/minute/second, and post-9999 UTC offset rejection).
        assert!(parse_rfc3339_utc_instant("9999-12-31T23:30:00-02:00").is_none());
        for expected in [
            "2000-02-29T00:00:00Z",
            "2100-03-01T00:00:00Z",
            "2200-03-01T00:00:00Z",
            "2400-02-29T23:59:59Z",
            "2026-02-15T13:45:07Z",
        ] {
            let Some((_, canonical)) = parse_and_canonicalize_rfc3339_utc(expected) else {
                return Err(format!("expected valid RFC 3339 timestamp `{expected}`").into());
            };
            assert_eq!(canonical, expected);
        }
        Ok(())
    }

    #[test]
    fn oscal_export_preserves_distinct_objectives_for_same_check_id_across_packs_and_multi_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let rev = reviewer()?;
        let verifier = KeyedRightsVerifier::new(rev.clone());
        let hds_controls = [
            PackControlContent {
                control_id: "HDS-2.0-ENC-01",
                verbatim_third_party_prose: None,
            },
            PackControlContent {
                control_id: "HDS-2.0-LOG-02",
                verbatim_third_party_prose: None,
            },
        ];
        let anssi_controls = [
            PackControlContent {
                control_id: "ANSSI-2024-TLS-01",
                verbatim_third_party_prose: None,
            },
            PackControlContent {
                control_id: "ANSSI-2024-AUD-02",
                verbatim_third_party_prose: None,
            },
        ];
        let hds_digest =
            compute_pack_control_manifest_digest("hds-referentiel", "2.0", &hds_controls)?;
        let hds_rights = signed_rights_with(
            &verifier,
            "rights-hds-colliding-check",
            None,
            "hds-referentiel",
            "2.0",
            DistributionMode::BuiltInReferenceMapping,
            "ID-only technical reference mapping",
            rev.clone(),
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            hds_digest,
        )?;
        let hds_token = admit_compliance_pack(
            "hds-referentiel",
            Some(&hds_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &hds_controls,
        )?;
        let anssi_digest =
            compute_pack_control_manifest_digest("anssi-guides", "2024", &anssi_controls)?;
        let anssi_rights = signed_rights_with(
            &verifier,
            "rights-anssi-colliding-check",
            None,
            "anssi-guides",
            "2024",
            DistributionMode::BuiltInReferenceMapping,
            "ID-only technical reference mapping",
            rev,
            TEST_ISSUED_EPOCH,
            Some(TEST_EXPIRY_EPOCH),
            false,
            anssi_digest,
        )?;
        let anssi_token = admit_compliance_pack(
            "anssi-guides",
            Some(&anssi_rights),
            &verifier,
            TEST_NOW_EPOCH,
            &anssi_controls,
        )?;

        let shared_check_id = "CHK.SHARED.01";
        let checks = vec![
            ComplianceCheckInput {
                record_id: "rec-hds-same-check".to_owned(),
                tenant_id: tenant_a(),
                asset_id: "node-clinic-01".to_owned(),
                policy_revision_digest: try_sha256(b"rev-hds-shared-check")?,
                pack_id: "hds-referentiel".to_owned(),
                pack_version: "2.0".to_owned(),
                check_id: shared_check_id.to_owned(),
                collected_at_rfc3339: "2026-12-14T10:00:00Z".to_owned(),
                signer: "agent-clinic-01".to_owned(),
                signature_algorithm: "ml-dsa-65".to_owned(),
                status: ComplianceCheckStatus::Pass,
                mappings: vec![
                    ControlMapping {
                        framework: "HDS".to_owned(),
                        framework_version: "2.0".to_owned(),
                        control_id: "HDS-2.0-ENC-01".to_owned(),
                        mapping_version: "1.0".to_owned(),
                    },
                    ControlMapping {
                        framework: "HDS".to_owned(),
                        framework_version: "2.0".to_owned(),
                        control_id: "HDS-2.0-LOG-02".to_owned(),
                        mapping_version: "1.0".to_owned(),
                    },
                ],
            },
            ComplianceCheckInput {
                record_id: "rec-anssi-same-check".to_owned(),
                tenant_id: tenant_a(),
                asset_id: "node-clinic-01".to_owned(),
                policy_revision_digest: try_sha256(b"rev-anssi-shared-check")?,
                pack_id: "anssi-guides".to_owned(),
                pack_version: "2024".to_owned(),
                check_id: shared_check_id.to_owned(),
                collected_at_rfc3339: "2026-12-14T10:01:00Z".to_owned(),
                signer: "agent-clinic-01".to_owned(),
                signature_algorithm: "ml-dsa-65".to_owned(),
                status: ComplianceCheckStatus::Fail,
                mappings: vec![
                    ControlMapping {
                        framework: "ANSSI".to_owned(),
                        framework_version: "2024".to_owned(),
                        control_id: "ANSSI-2024-TLS-01".to_owned(),
                        mapping_version: "1.0".to_owned(),
                    },
                    ControlMapping {
                        framework: "ANSSI".to_owned(),
                        framework_version: "2024".to_owned(),
                        control_id: "ANSSI-2024-AUD-02".to_owned(),
                        mapping_version: "1.0".to_owned(),
                    },
                ],
            },
        ];

        let bundle = export_oscal_1_2_assessment_results(
            EXPORT_UUID_1,
            tenant_a(),
            "2026-12-14T10:05:00Z",
            TEST_NOW_EPOCH,
            &checks,
            &[hds_token, anssi_token],
            &AllowAllRevocationChecker,
        )?;
        assert_valid_oscal_1_2_bundle(&bundle, EXPORT_UUID_1, 2)?;

        let parsed = mcj1::parse(&bundle.canonical_json)?;
        let JsonValue::Object(root) = parsed else {
            return Err("OSCAL root must be object".into());
        };
        let ar = require_json_obj(&root, "assessment-results")?;
        let local_defs = require_json_obj(ar, "local-definitions")?;
        let objectives = require_json_arr(local_defs, "objectives-and-methods")?;
        assert_eq!(objectives.len(), 2);

        let mut obj_by_pack: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        for obj_val in objectives {
            let JsonValue::Object(obj) = obj_val else {
                return Err("objective entry must be object".into());
            };
            let props = require_json_arr(obj, "props")?;
            let mut pack_id = String::new();
            let mut mapped = Vec::new();
            for prop_val in props {
                let JsonValue::Object(prop) = prop_val else {
                    return Err("prop entry must be object".into());
                };
                match require_json_str(prop, "name")? {
                    "pack-id" => pack_id = require_json_str(prop, "value")?.to_owned(),
                    "mapped-control" => {
                        mapped.push(require_json_str(prop, "value")?.to_owned());
                    }
                    _ => {}
                }
            }
            let parts = require_json_arr(obj, "parts")?;
            let JsonValue::Object(part0) = &parts[0] else {
                return Err("objective part must be object".into());
            };
            let part_id = require_json_str(part0, "id")?.to_owned();
            obj_by_pack.insert(pack_id, (part_id, mapped));
        }
        assert_eq!(obj_by_pack.len(), 2);
        let Some((hds_obj_id, hds_mapped)) = obj_by_pack.get("hds-referentiel") else {
            return Err("missing hds-referentiel objective".into());
        };
        let Some((anssi_obj_id, anssi_mapped)) = obj_by_pack.get("anssi-guides") else {
            return Err("missing anssi-guides objective".into());
        };
        assert_ne!(hds_obj_id, anssi_obj_id);
        assert_eq!(
            hds_mapped,
            &vec![
                "HDS/2.0/HDS-2.0-ENC-01".to_owned(),
                "HDS/2.0/HDS-2.0-LOG-02".to_owned(),
            ]
        );
        assert_eq!(
            anssi_mapped,
            &vec![
                "ANSSI/2024/ANSSI-2024-AUD-02".to_owned(),
                "ANSSI/2024/ANSSI-2024-TLS-01".to_owned(),
            ]
        );

        let results = require_json_arr(ar, "results")?;
        let JsonValue::Object(res0) = &results[0] else {
            return Err("result entry must be object".into());
        };
        let findings = require_json_arr(res0, "findings")?;
        assert_eq!(findings.len(), 2);
        let mut finding_targets = BTreeSet::new();
        for f_val in findings {
            let JsonValue::Object(f) = f_val else {
                return Err("finding must be object".into());
            };
            let target = require_json_obj(f, "target")?;
            finding_targets.insert(require_json_str(target, "target-id")?.to_owned());
        }
        assert_eq!(
            finding_targets,
            BTreeSet::from([hds_obj_id.clone(), anssi_obj_id.clone()])
        );
        Ok(())
    }
}
