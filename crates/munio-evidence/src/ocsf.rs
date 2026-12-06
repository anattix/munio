//! Pinned OCSF 1.10.0 evidence projections and coverage/loss manifests.
//!
//! Only profiles with a ratified OCSF 1.10.0 mapping are projected (`compliance-assessment` -> 2003,
//! `inventory-observation` -> 5001 for device/asset subjects, `vulnerability-finding` -> 2002).
//! Whole execution receipts and attestation appraisals remain native signed records without
//! inventing OCSF class numbers.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use munio_contracts::mcj1::JsonValue;

use crate::OCSF_SCHEMA_VERSION;
use crate::verifier::{EvidenceProfile, VerifiedEvidence, status_from_status_id};

/// Coverage and loss manifest documenting projected vs native-only fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcsfCoverageManifest {
    /// Pinned OCSF schema version (`"1.10.0"`).
    pub ocsf_version: &'static str,
    /// Munio evidence profile name.
    pub profile: &'static str,
    /// Projected OCSF class UID, or `None` when the record remains native-only.
    pub class_uid: Option<u16>,
    /// Native top-level fields represented in the OCSF projection.
    pub projected_fields: Vec<&'static str>,
    /// Native top-level fields not represented in OCSF (preserved in the signed native record).
    pub unprojected_native_fields: Vec<String>,
    /// Explanation when no OCSF class is emitted.
    pub native_only_reason: Option<&'static str>,
}

/// Output of projecting a [`VerifiedEvidence`] record to pinned OCSF 1.10.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcsfProjection {
    /// Pinned OCSF schema version (`"1.10.0"`).
    pub ocsf_version: &'static str,
    /// Projected OCSF JSON object when a ratified mapping applies.
    pub event: Option<JsonValue>,
    /// Deterministic coverage and loss manifest for auditability.
    pub manifest: OcsfCoverageManifest,
}

/// Project a [`VerifiedEvidence`] record into pinned OCSF 1.10.0 with a coverage/loss manifest.
#[must_use]
pub fn project_to_ocsf(evidence: &VerifiedEvidence) -> OcsfProjection {
    let top_keys: Vec<String> = match &evidence.record {
        JsonValue::Object(map) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };

    match evidence.profile {
        EvidenceProfile::ComplianceAssessment => project_compliance(evidence, &top_keys),
        EvidenceProfile::InventoryObservation => project_inventory(evidence, &top_keys),
        EvidenceProfile::VulnerabilityFinding => project_vulnerability(evidence, &top_keys),
        EvidenceProfile::ExecutionReceipt => native_only(
            evidence.profile,
            &top_keys,
            "execution-receipt remains a signed native record; no ratified OCSF class",
        ),
        EvidenceProfile::AttestationAppraisal => native_only(
            evidence.profile,
            &top_keys,
            "attestation-appraisal remains a signed native record; no ratified OCSF class",
        ),
    }
}

fn native_only(
    profile: EvidenceProfile,
    top_keys: &[String],
    reason: &'static str,
) -> OcsfProjection {
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: None,
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: profile.as_str(),
            class_uid: None,
            projected_fields: Vec::new(),
            unprojected_native_fields: top_keys.to_vec(),
            native_only_reason: Some(reason),
        },
    }
}

fn unprojected_keys(top_keys: &[String], projected: &[&str]) -> Vec<String> {
    top_keys
        .iter()
        .filter(|k| !projected.contains(&k.as_str()))
        .cloned()
        .collect()
}

fn base_ocsf_metadata(
    class_uid: i64,
    record_id: &str,
    tenant_id: &str,
) -> BTreeMap<String, JsonValue> {
    let mut meta = BTreeMap::new();
    meta.insert(
        "version".to_string(),
        JsonValue::String(OCSF_SCHEMA_VERSION.to_string()),
    );
    meta.insert("uid".to_string(), JsonValue::String(record_id.to_string()));
    meta.insert(
        "tenant_uid".to_string(),
        JsonValue::String(tenant_id.to_string()),
    );

    let mut event = BTreeMap::new();
    event.insert("class_uid".to_string(), JsonValue::Int(class_uid));
    event.insert("metadata".to_string(), JsonValue::Object(meta));
    event
}

fn project_compliance(evidence: &VerifiedEvidence, top_keys: &[String]) -> OcsfProjection {
    let mut event = base_ocsf_metadata(2003, &evidence.record_id, &evidence.tenant_id);
    // Top-level finding status_id is independent triage lifecycle (1 = New), never compliance result.
    event.insert("status_id".to_string(), JsonValue::Int(1));

    let mut compliance = BTreeMap::new();
    if let JsonValue::Object(map) = &evidence.record {
        if let Some(JsonValue::Object(result)) = map.get("result")
            && let Some(JsonValue::Int(cid)) = result.get("status_id")
        {
            compliance.insert("status_id".to_string(), JsonValue::Int(*cid));
            if let Some(label) = status_from_status_id(*cid) {
                compliance.insert("status".to_string(), JsonValue::String(label.to_string()));
            }
        }
        if let Some(check) = map.get("check") {
            compliance.insert("check".to_string(), check.clone());
        }
        if let Some(mappings) = map.get("mappings") {
            compliance.insert("controls".to_string(), mappings.clone());
        }
    }
    event.insert("compliance".to_string(), JsonValue::Object(compliance));

    let projected = vec!["record_id", "tenant_id", "result", "check", "mappings"];
    let unprojected = unprojected_keys(top_keys, &projected);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile.as_str(),
            class_uid: Some(2003),
            projected_fields: projected,
            unprojected_native_fields: unprojected,
            native_only_reason: None,
        },
    }
}

fn project_inventory(evidence: &VerifiedEvidence, top_keys: &[String]) -> OcsfProjection {
    // OCSF 5001 applies to actual device/asset facts, not arbitrary non-device subject kinds.
    let subject_kind = match &evidence.record {
        JsonValue::Object(map) => match map.get("subject") {
            Some(JsonValue::Object(subj)) => match subj.get("kind") {
                Some(JsonValue::String(k)) => k.as_str(),
                _ => "",
            },
            _ => "",
        },
        _ => "",
    };
    if subject_kind != "device" && subject_kind != "asset" {
        return native_only(
            evidence.profile,
            top_keys,
            "OCSF 5001 projects device/asset subjects only; non-device inventory remains native",
        );
    }

    let mut event = base_ocsf_metadata(5001, &evidence.record_id, &evidence.tenant_id);
    if let JsonValue::Object(map) = &evidence.record {
        if let Some(subject) = map.get("subject") {
            event.insert("device".to_string(), subject.clone());
        }
        if let Some(digest) = map.get("snapshot_digest") {
            event.insert("snapshot_digest".to_string(), digest.clone());
        }
    }

    let projected = vec!["record_id", "tenant_id", "subject", "snapshot_digest"];
    let unprojected = unprojected_keys(top_keys, &projected);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile.as_str(),
            class_uid: Some(5001),
            projected_fields: projected,
            unprojected_native_fields: unprojected,
            native_only_reason: None,
        },
    }
}

fn project_vulnerability(evidence: &VerifiedEvidence, top_keys: &[String]) -> OcsfProjection {
    let mut event = base_ocsf_metadata(2002, &evidence.record_id, &evidence.tenant_id);
    event.insert("status_id".to_string(), JsonValue::Int(1));
    if let JsonValue::Object(map) = &evidence.record {
        if let Some(aliases) = map.get("vulnerability_aliases") {
            event.insert("vulnerabilities".to_string(), aliases.clone());
        }
        if let Some(source) = map.get("advisory_source") {
            event.insert("advisory_source".to_string(), source.clone());
        }
    }

    let projected = vec![
        "record_id",
        "tenant_id",
        "vulnerability_aliases",
        "advisory_source",
    ];
    let unprojected = unprojected_keys(top_keys, &projected);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile.as_str(),
            class_uid: Some(2002),
            projected_fields: projected,
            unprojected_native_fields: unprojected,
            native_only_reason: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use alloc::vec;

    use munio_contracts::mcj1::JsonValue;

    use super::*;
    use crate::verifier::{AuthorityOrigin, DispatchBranch};

    fn make_verified(profile: EvidenceProfile, record: JsonValue) -> VerifiedEvidence {
        VerifiedEvidence {
            branch: DispatchBranch::Current02,
            schema_version: "0.2",
            record_id: "rec-1".to_string(),
            tenant_id: "tenant-1".to_string(),
            profile,
            origin: AuthorityOrigin::Native,
            ocsf_class_uid: None,
            unmapped_legacy_fields: Vec::new(),
            record,
        }
    }

    #[test]
    fn compliance_inventory_vulnerability_and_native_only_projections_are_exact() {
        // Compliance assessment with result/check/mappings.
        let mut res = BTreeMap::new();
        res.insert("status_id".to_string(), JsonValue::Int(1));
        let mut rec = BTreeMap::new();
        rec.insert(
            "record_id".to_string(),
            JsonValue::String("rec-1".to_string()),
        );
        rec.insert(
            "tenant_id".to_string(),
            JsonValue::String("tenant-1".to_string()),
        );
        rec.insert("result".to_string(), JsonValue::Object(res));
        rec.insert("check".to_string(), JsonValue::String("chk-1".to_string()));
        rec.insert("mappings".to_string(), JsonValue::Array(vec![]));
        rec.insert(
            "signature".to_string(),
            JsonValue::String("sig".to_string()),
        );

        let comp = project_to_ocsf(&make_verified(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(rec),
        ));
        assert_eq!(comp.manifest.class_uid, Some(2003));
        assert_eq!(
            comp.manifest.unprojected_native_fields,
            vec!["signature".to_string()]
        );
        let Some(JsonValue::Object(ev)) = comp.event else {
            return;
        };
        assert_eq!(ev.get("class_uid"), Some(&JsonValue::Int(2003)));
        assert_eq!(ev.get("status_id"), Some(&JsonValue::Int(1)));
        if let Some(JsonValue::Object(c)) = ev.get("compliance") {
            assert_eq!(
                c.get("status"),
                Some(&JsonValue::String("pass".to_string()))
            );
            assert_eq!(c.get("status_id"), Some(&JsonValue::Int(1)));
            assert!(c.contains_key("check"));
            assert!(c.contains_key("controls"));
        }

        // Inventory with device subject -> 5001.
        let mut subj_dev = BTreeMap::new();
        subj_dev.insert("kind".to_string(), JsonValue::String("device".to_string()));
        let mut inv_rec = BTreeMap::new();
        inv_rec.insert("subject".to_string(), JsonValue::Object(subj_dev));
        inv_rec.insert(
            "snapshot_digest".to_string(),
            JsonValue::String("sha256:abc".to_string()),
        );
        let inv_dev = project_to_ocsf(&make_verified(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(inv_rec),
        ));
        assert_eq!(inv_dev.manifest.class_uid, Some(5001));
        assert!(inv_dev.event.is_some());

        // Inventory with non-device subject -> native-only.
        let mut subj_svc = BTreeMap::new();
        subj_svc.insert("kind".to_string(), JsonValue::String("service".to_string()));
        let mut inv_svc_rec = BTreeMap::new();
        inv_svc_rec.insert("subject".to_string(), JsonValue::Object(subj_svc));
        let inv_svc = project_to_ocsf(&make_verified(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(inv_svc_rec),
        ));
        assert_eq!(inv_svc.manifest.class_uid, None);
        assert!(inv_svc.event.is_none());
        assert!(inv_svc.manifest.native_only_reason.is_some());

        // Inventory with non-object / malformed subject -> native-only without panicking.
        let inv_bad = project_to_ocsf(&make_verified(
            EvidenceProfile::InventoryObservation,
            JsonValue::Null,
        ));
        assert_eq!(inv_bad.manifest.class_uid, None);
        let mut inv_no_subj = BTreeMap::new();
        inv_no_subj.insert("subject".to_string(), JsonValue::Null);
        assert_eq!(
            project_to_ocsf(&make_verified(
                EvidenceProfile::InventoryObservation,
                JsonValue::Object(inv_no_subj),
            ))
            .manifest
            .class_uid,
            None
        );
        let mut bad_kind = BTreeMap::new();
        bad_kind.insert("kind".to_string(), JsonValue::Int(7));
        let mut inv_bad_kind = BTreeMap::new();
        inv_bad_kind.insert("subject".to_string(), JsonValue::Object(bad_kind));
        assert_eq!(
            project_to_ocsf(&make_verified(
                EvidenceProfile::InventoryObservation,
                JsonValue::Object(inv_bad_kind),
            ))
            .manifest
            .class_uid,
            None
        );

        // Vulnerability finding -> 2002.
        let mut vuln_rec = BTreeMap::new();
        vuln_rec.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![]),
        );
        vuln_rec.insert(
            "advisory_source".to_string(),
            JsonValue::Object(BTreeMap::new()),
        );
        let vuln = project_to_ocsf(&make_verified(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(vuln_rec),
        ));
        assert_eq!(vuln.manifest.class_uid, Some(2002));
        assert!(vuln.event.is_some());

        // Minimal empty-object records exercise missing-optional-field paths safely.
        let min_comp = project_to_ocsf(&make_verified(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(BTreeMap::new()),
        ));
        assert_eq!(min_comp.manifest.class_uid, Some(2003));
        let mut min_inv_subj = BTreeMap::new();
        min_inv_subj.insert("kind".to_string(), JsonValue::String("asset".to_string()));
        let mut min_inv = BTreeMap::new();
        min_inv.insert("subject".to_string(), JsonValue::Object(min_inv_subj));
        assert_eq!(
            project_to_ocsf(&make_verified(
                EvidenceProfile::InventoryObservation,
                JsonValue::Object(min_inv),
            ))
            .manifest
            .class_uid,
            Some(5001)
        );
        assert_eq!(
            project_to_ocsf(&make_verified(
                EvidenceProfile::VulnerabilityFinding,
                JsonValue::Object(BTreeMap::new()),
            ))
            .manifest
            .class_uid,
            Some(2002)
        );
    }
}
