//! Pinned OCSF 1.10.0 schema conformance tests for `munio-evidence` projections.
//!
//! Validates every projected OCSF event (`2003` compliance_finding, `5001` inventory_info,
//! `2002` vulnerability_finding) against the vendored Apache-2.0 upstream OCSF `v1.10.0`
//! schema subset (`tests/fixtures/ocsf-1.10.0-schema.json`), recursively checking inheritance
//! chains, required attributes, closed attribute sets (zero illegal top-level or nested keys),
//! dictionary attribute types and array shapes, nested OCSF object schemas (including
//! `objects.check` for `compliance.checks[*]`), enum memberships,
//! `type_uid = class_uid * 100 + activity_id`, and `at_least_one` / `just_one` constraints.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::sha256;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::ocsf::{
    OcsfCoverageManifest, OcsfProductMetadata, eligible_ocsf_class_uid,
    project_authenticated_to_ocsf, project_to_ocsf, project_to_ocsf_with_product,
};
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
    validate_evidence_schema_bytes, verify_evidence_authenticated,
};

const OCSF_SCHEMA_JSON: &str = include_str!("fixtures/ocsf-1.10.0-schema.json");
const OCSF_PROVENANCE_JSON: &str = include_str!("fixtures/ocsf-1.10.0-provenance.json");
const PINNED_OCSF_FIXTURE_SHA256: &str =
    "00d4c032ac6c8896dda50e187255b1febd0b6926b8a7515af1f78f42dc4e858b";
const DIG_A: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIG_B: &str = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const DIG_C: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DIG_D: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const DIG_E: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

struct ResolvedSchema {
    attributes: BTreeSet<String>,
    required: BTreeSet<String>,
    enums: BTreeMap<String, BTreeSet<i64>>,
    at_least_one: Vec<Vec<String>>,
    just_one: Vec<Vec<String>>,
}

struct SchemaRegistry<'a> {
    objects: &'a BTreeMap<String, JsonValue>,
    dictionary: &'a BTreeMap<String, JsonValue>,
    types: &'a BTreeMap<String, JsonValue>,
}

fn load_schema_root() -> Result<BTreeMap<String, JsonValue>, String> {
    match mcj1::parse(OCSF_SCHEMA_JSON).map_err(|e| format!("failed to parse OCSF schema: {e}"))? {
        JsonValue::Object(map) => Ok(map),
        _ => Err("OCSF schema root must be a JSON object".to_owned()),
    }
}

fn resolve_definition(
    section: &BTreeMap<String, JsonValue>,
    name: &str,
) -> Result<ResolvedSchema, String> {
    let mut chain: Vec<&BTreeMap<String, JsonValue>> = Vec::new();
    let mut cursor = Some(name);
    while let Some(cur) = cursor {
        let Some(JsonValue::Object(def)) = section.get(cur) else {
            return Err(format!("missing schema definition `{cur}`"));
        };
        chain.push(def);
        cursor = match def.get("extends") {
            Some(JsonValue::String(parent)) => Some(parent.as_str()),
            _ => None,
        };
    }
    chain.reverse();

    let mut attributes = BTreeSet::new();
    let mut required = BTreeSet::new();
    let mut enums: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    let mut at_least_one: Vec<Vec<String>> = Vec::new();
    let mut just_one: Vec<Vec<String>> = Vec::new();

    for def in chain {
        if let Some(JsonValue::Object(attrs)) = def.get("attributes") {
            for (attr_name, spec) in attrs {
                attributes.insert(attr_name.clone());
                if let JsonValue::Object(spec_map) = spec {
                    if let Some(JsonValue::String(req)) = spec_map.get("requirement") {
                        if req == "required" {
                            required.insert(attr_name.clone());
                        } else {
                            required.remove(attr_name);
                        }
                    }
                    if let Some(JsonValue::Array(vals)) = spec_map.get("enum") {
                        let entry = enums.entry(attr_name.clone()).or_default();
                        for val in vals {
                            if let JsonValue::Int(n) = val {
                                entry.insert(*n);
                            }
                        }
                    }
                }
            }
        }
        if let Some(JsonValue::Object(constraints)) = def.get("constraints") {
            if let Some(JsonValue::Array(fields)) = constraints.get("at_least_one") {
                at_least_one.push(
                    fields
                        .iter()
                        .filter_map(|v| match v {
                            JsonValue::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                );
            }
            if let Some(JsonValue::Array(fields)) = constraints.get("just_one") {
                just_one.push(
                    fields
                        .iter()
                        .filter_map(|v| match v {
                            JsonValue::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                );
            }
        }
    }

    Ok(ResolvedSchema {
        attributes,
        required,
        enums,
        at_least_one,
        just_one,
    })
}

fn validate_typed_value(
    val: &JsonValue,
    ocsf_type: &str,
    path: &str,
    registry: &SchemaRegistry<'_>,
) -> Result<(), String> {
    if ocsf_type == "object" {
        return match val {
            JsonValue::Object(_) => Ok(()),
            _ => Err(format!("{path}: expected OCSF open object")),
        };
    }
    if registry.objects.contains_key(ocsf_type) {
        let JsonValue::Object(sub_map) = val else {
            return Err(format!("{path}: expected OCSF `{ocsf_type}` object"));
        };
        let sub_schema = resolve_definition(registry.objects, ocsf_type)?;
        return validate_object_against_schema(sub_map, &sub_schema, path, &[], registry);
    }
    let Some(JsonValue::String(base_kind)) = registry.types.get(ocsf_type) else {
        return Err(format!("{path}: unknown OCSF type `{ocsf_type}`"));
    };
    let ok = match base_kind.as_str() {
        "string" => matches!(val, JsonValue::String(_)),
        "integer" => matches!(val, JsonValue::Int(_)),
        "boolean" => matches!(val, JsonValue::Bool(_)),
        "object" => matches!(val, JsonValue::Object(_)),
        other => return Err(format!("{path}: unsupported primitive kind `{other}`")),
    };
    if !ok {
        return Err(format!(
            "{path}: value does not match OCSF type `{ocsf_type}` ({base_kind})"
        ));
    }
    Ok(())
}

fn validate_object_against_schema(
    obj: &BTreeMap<String, JsonValue>,
    schema: &ResolvedSchema,
    path: &str,
    skip_enum_keys: &[&str],
    registry: &SchemaRegistry<'_>,
) -> Result<(), String> {
    for req in &schema.required {
        if !obj.contains_key(req) {
            return Err(format!("{path}: missing required attribute `{req}`"));
        }
    }
    for (key, val) in obj {
        if !schema.attributes.contains(key) {
            return Err(format!(
                "{path}: illegal attribute `{key}` not defined in OCSF 1.10.0"
            ));
        }
        let Some(JsonValue::Object(dict_entry)) = registry.dictionary.get(key) else {
            return Err(format!(
                "{path}.{key}: missing attribute definition in OCSF dictionary"
            ));
        };
        let Some(JsonValue::String(ocsf_type)) = dict_entry.get("type") else {
            return Err(format!(
                "{path}.{key}: dictionary entry missing `type` string"
            ));
        };
        let is_array = matches!(dict_entry.get("is_array"), Some(JsonValue::Bool(true)));
        let attr_path = format!("{path}.{key}");
        if is_array {
            let JsonValue::Array(items) = val else {
                return Err(format!("{attr_path}: expected JSON array of `{ocsf_type}`"));
            };
            for (idx, item) in items.iter().enumerate() {
                validate_typed_value(item, ocsf_type, &format!("{attr_path}[{idx}]"), registry)?;
            }
        } else {
            validate_typed_value(val, ocsf_type, &attr_path, registry)?;
        }
    }
    for (attr, allowed) in &schema.enums {
        if skip_enum_keys.contains(&attr.as_str()) {
            continue;
        }
        if let Some(val) = obj.get(attr) {
            let JsonValue::Int(n) = val else {
                return Err(format!("{path}.{attr}: enum value must be integer"));
            };
            if !allowed.contains(n) {
                return Err(format!(
                    "{path}.{attr}: value {n} not in allowed enum {allowed:?}"
                ));
            }
        }
    }
    for group in &schema.at_least_one {
        if !group.iter().any(|k| obj.contains_key(k)) {
            return Err(format!(
                "{path}: violates at_least_one constraint {group:?}"
            ));
        }
    }
    for group in &schema.just_one {
        let count = group.iter().filter(|k| obj.contains_key(*k)).count();
        if count != 1 {
            return Err(format!(
                "{path}: violates just_one constraint {group:?} (found {count})"
            ));
        }
    }
    Ok(())
}

fn validate_ocsf_event(
    event: &JsonValue,
    expected_event_name: &str,
    expected_class_uid: i64,
    expected_category_uid: i64,
) -> Result<(), String> {
    let root = load_schema_root()?;
    let Some(JsonValue::Object(events)) = root.get("events") else {
        return Err("schema missing events section".to_owned());
    };
    let Some(JsonValue::Object(objects)) = root.get("objects") else {
        return Err("schema missing objects section".to_owned());
    };
    let Some(JsonValue::Object(dictionary)) = root.get("dictionary") else {
        return Err("schema missing dictionary section".to_owned());
    };
    let Some(JsonValue::Object(types)) = root.get("types") else {
        return Err("schema missing types section".to_owned());
    };
    let JsonValue::Object(ev_map) = event else {
        return Err("OCSF event must be a JSON object".to_owned());
    };
    let registry = SchemaRegistry {
        objects,
        dictionary,
        types,
    };

    let event_schema = resolve_definition(events, expected_event_name)?;
    validate_object_against_schema(
        ev_map,
        &event_schema,
        expected_event_name,
        &["class_uid", "category_uid"],
        &registry,
    )?;

    // Verify class_uid, category_uid, activity_id, and type_uid arithmetic.
    let Some(JsonValue::Int(class_uid)) = ev_map.get("class_uid") else {
        return Err("class_uid must be integer".to_owned());
    };
    let Some(JsonValue::Int(category_uid)) = ev_map.get("category_uid") else {
        return Err("category_uid must be integer".to_owned());
    };
    let Some(JsonValue::Int(activity_id)) = ev_map.get("activity_id") else {
        return Err("activity_id must be integer".to_owned());
    };
    let Some(JsonValue::Int(type_uid)) = ev_map.get("type_uid") else {
        return Err("type_uid must be integer".to_owned());
    };
    if *class_uid != expected_class_uid {
        return Err(format!(
            "expected class_uid {expected_class_uid}, got {class_uid}"
        ));
    }
    if *category_uid != expected_category_uid {
        return Err(format!(
            "expected category_uid {expected_category_uid}, got {category_uid}"
        ));
    }
    if *type_uid != class_uid * 100 + activity_id {
        return Err(format!(
            "type_uid {type_uid} != class_uid ({class_uid}) * 100 + activity_id ({activity_id})"
        ));
    }

    let Some(JsonValue::Object(meta)) = ev_map.get("metadata") else {
        return Err("metadata must be object".to_owned());
    };
    assert_eq!(
        meta.get("version"),
        Some(&JsonValue::String(OCSF_SCHEMA_VERSION.to_owned()))
    );

    if expected_event_name == "compliance_finding"
        && let Some(JsonValue::Object(comp)) = ev_map.get("compliance")
    {
        validate_ocsf_compliance_caption(comp, "compliance")?;
        if let Some(JsonValue::Array(checks)) = comp.get("checks") {
            for (idx, chk) in checks.iter().enumerate() {
                if let JsonValue::Object(chk_map) = chk {
                    validate_ocsf_compliance_caption(
                        chk_map,
                        &format!("compliance.checks[{idx}]"),
                    )?;
                }
            }
        }
    }

    if expected_event_name == "vulnerability_finding" {
        let Some(JsonValue::Array(vulns)) = ev_map.get("vulnerabilities") else {
            return Err("vulnerabilities must be array".to_owned());
        };
        if vulns.is_empty() {
            return Err("vulnerabilities array must not be empty".to_owned());
        }
    }

    Ok(())
}

fn validate_ocsf_compliance_caption(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
) -> Result<(), String> {
    if let (Some(JsonValue::Int(status_id)), Some(JsonValue::String(status))) =
        (obj.get("status_id"), obj.get("status"))
    {
        let expected = match *status_id {
            0 => "Unknown",
            1 => "Pass",
            2 => "Warning",
            3 => "Fail",
            99 => "Other",
            other => {
                return Err(format!("{path}: unsupported compliance status_id {other}"));
            }
        };
        if status != expected {
            return Err(format!(
                "{path}: status caption `{status}` does not match OCSF 1.10.0 caption `{expected}` for status_id {status_id}"
            ));
        }
    }
    Ok(())
}

fn assert_manifest_partition(
    record: &JsonValue,
    manifest: &OcsfCoverageManifest,
) -> Result<(), String> {
    let JsonValue::Object(map) = record else {
        return Err("expected JSON object evidence record".to_owned());
    };
    let expected: BTreeSet<String> = map.keys().cloned().collect();
    let projected: BTreeSet<String> = manifest
        .projected_fields
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let dual: BTreeSet<String> = manifest
        .projected_and_preserved_fields
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let unmapped: BTreeSet<String> = manifest
        .unmapped_preserved_fields
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let unprojected: BTreeSet<String> =
        manifest.unprojected_native_fields.iter().cloned().collect();

    assert!(projected.is_disjoint(&dual));
    assert!(projected.is_disjoint(&unmapped));
    assert!(projected.is_disjoint(&unprojected));
    assert!(dual.is_disjoint(&unmapped));
    assert!(dual.is_disjoint(&unprojected));
    assert!(unmapped.is_disjoint(&unprojected));

    let union: BTreeSet<String> = projected
        .union(&dual)
        .chain(unmapped.iter())
        .chain(unprojected.iter())
        .cloned()
        .collect();
    assert_eq!(union, expected);
    Ok(())
}

fn unmapped_string<'a>(event: &'a JsonValue, key: &str) -> Option<&'a str> {
    let JsonValue::Object(ev) = event else {
        return None;
    };
    let JsonValue::Object(unmapped) = ev.get("unmapped")? else {
        return None;
    };
    match unmapped.get(key) {
        Some(JsonValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

struct AcceptAllVerifier;

impl EvidenceSignatureVerifier for AcceptAllVerifier {
    fn verify_signature(
        &self,
        _context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        assert!(!signing_payload.is_empty());
        assert!(!signature.digest.is_empty());
        Ok(())
    }
}

#[test]
fn projected_compliance_inventory_and_vulnerability_events_conform_to_ocsf_1_10_0()
-> Result<(), Box<dyn std::error::Error>> {
    let compliance_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-comp-1","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56.789Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"}},"mappings":[{{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0","indicative":true}},{{"framework":"ANSSI","framework_version":"2.0","control_id":"R1","mapping_version":"1.0"}}],"result":{{"status":"fail","status_id":3}}}}"#
    );
    let comp_ev = validate_evidence_schema_bytes(compliance_json.as_bytes(), sha256)?;
    let comp_proj = project_to_ocsf(&comp_ev);
    assert_eq!(comp_ev.ocsf_class_uid(), comp_proj.manifest.class_uid);
    assert_eq!(comp_proj.manifest.class_uid, Some(2003));
    assert_manifest_partition(comp_ev.record(), &comp_proj.manifest)?;
    let comp_event = comp_proj.event.as_ref().ok_or("missing compliance event")?;
    validate_ocsf_event(comp_event, "compliance_finding", 2003, 2)?;
    assert_eq!(
        unmapped_string(comp_event, "munio_verification_state"),
        Some("unverified_schema_only")
    );
    // Verify compliance.checks[0] is an OCSF `check` object with uid, name, version, status_id, standards.
    if let JsonValue::Object(ev_map) = comp_event
        && let Some(JsonValue::Object(comp)) = ev_map.get("compliance")
        && let Some(JsonValue::Array(checks)) = comp.get("checks")
        && let Some(JsonValue::Object(check0)) = checks.first()
    {
        assert_eq!(
            check0.get("uid"),
            Some(&JsonValue::String("CIS-1.1.1".to_owned()))
        );
        assert_eq!(
            check0.get("name"),
            Some(&JsonValue::String("CIS-1.1.1".to_owned()))
        );
        assert_eq!(
            check0.get("version"),
            Some(&JsonValue::String("1.0.0".to_owned()))
        );
        assert_eq!(check0.get("status_id"), Some(&JsonValue::Int(3)));
        assert_eq!(
            check0.get("status"),
            Some(&JsonValue::String("Fail".to_owned()))
        );
    } else {
        return Err("expected compliance.checks[0] object".into());
    }

    // Authenticated compliance projection marks unmapped.munio_verification_state == "authenticated"
    // and produces identical output whether called via `project_authenticated_to_ocsf` or `project_to_ocsf`.
    let comp_auth =
        verify_evidence_authenticated(compliance_json.as_bytes(), sha256, &AcceptAllVerifier)?;
    let comp_auth_proj = project_authenticated_to_ocsf(&comp_auth);
    assert_eq!(comp_auth_proj, project_to_ocsf(comp_auth.evidence()));
    let comp_auth_event = comp_auth_proj
        .event
        .as_ref()
        .ok_or("missing authenticated compliance event")?;
    validate_ocsf_event(comp_auth_event, "compliance_finding", 2003, 2)?;
    assert_eq!(
        unmapped_string(comp_auth_event, "munio_verification_state"),
        Some("authenticated")
    );

    let inventory_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-inv-1","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_C}"}},"subject":{{"kind":"device","id":"dev-01","name":"ward-ws-01","hostname":"ward-ws-01.hosp.local"}},"profile":"inventory-observation","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56+01:00"}},"inventory_schema_version":"0.2","snapshot_digest":"{DIG_B}","result":{{"status":"collected"}}}}"#
    );
    let inv_ev = validate_evidence_schema_bytes(inventory_json.as_bytes(), sha256)?;
    let inv_proj = project_to_ocsf(&inv_ev);
    assert_eq!(inv_ev.ocsf_class_uid(), inv_proj.manifest.class_uid);
    assert_eq!(inv_proj.manifest.class_uid, Some(5001));
    assert_manifest_partition(inv_ev.record(), &inv_proj.manifest)?;
    let inv_event = inv_proj.event.as_ref().ok_or("missing inventory event")?;
    validate_ocsf_event(inv_event, "inventory_info", 5001, 5)?;
    assert_eq!(
        unmapped_string(inv_event, "munio_verification_state"),
        Some("unverified_schema_only")
    );

    let vuln_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-vul-1","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_D}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"vulnerability-finding","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"vulnerability_aliases":["CVE-2026-12345","CWE-787","GHSA-abcd-efgh-ijkl"],"advisory_source":{{"format":"csaf","document_id":"CSAF-2026-01","revision":"2"}},"result":{{"status":"affected"}}}}"#
    );
    let vuln_ev = validate_evidence_schema_bytes(vuln_json.as_bytes(), sha256)?;
    let vuln_proj = project_to_ocsf_with_product(
        &vuln_ev,
        &OcsfProductMetadata {
            name: "Munio".to_owned(),
            vendor_name: "Anattix".to_owned(),
            version: "0.1.0".to_owned(),
        },
    );
    assert_eq!(vuln_ev.ocsf_class_uid(), vuln_proj.manifest.class_uid);
    assert_eq!(vuln_proj.manifest.class_uid, Some(2002));
    assert_manifest_partition(vuln_ev.record(), &vuln_proj.manifest)?;
    let vuln_event = vuln_proj.event.as_ref().ok_or("missing vuln event")?;
    validate_ocsf_event(vuln_event, "vulnerability_finding", 2002, 2)?;
    assert_eq!(
        unmapped_string(vuln_event, "munio_verification_state"),
        Some("unverified_schema_only")
    );

    // Vulnerability finding with empty aliases still conforms via advisory_source.document_id.
    let vuln_adv_only = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-vul-2","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_E}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"vulnerability-finding","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"vulnerability_aliases":[],"advisory_source":{{"format":"csaf","document_id":"CSAF-2026-99","revision":"1"}},"result":{{"status":"affected"}}}}"#
    );
    let vuln_adv_ev = validate_evidence_schema_bytes(vuln_adv_only.as_bytes(), sha256)?;
    let vuln_adv_proj = project_to_ocsf(&vuln_adv_ev);
    assert_eq!(
        vuln_adv_ev.ocsf_class_uid(),
        vuln_adv_proj.manifest.class_uid
    );
    assert_eq!(vuln_adv_proj.manifest.class_uid, Some(2002));
    assert_manifest_partition(vuln_adv_ev.record(), &vuln_adv_proj.manifest)?;
    let vuln_adv_event = vuln_adv_proj
        .event
        .as_ref()
        .ok_or("missing advisory-only vuln event")?;
    validate_ocsf_event(vuln_adv_event, "vulnerability_finding", 2002, 2)?;

    // Non-device inventory remains native-only in both metadata and projection.
    let service_inv = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-inv-svc","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"service","id":"svc-postgres"}},"profile":"inventory-observation","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"inventory_schema_version":"0.2","snapshot_digest":"{DIG_C}","result":{{"status":"collected"}}}}"#
    );
    let svc_ev = validate_evidence_schema_bytes(service_inv.as_bytes(), sha256)?;
    let svc_proj = project_to_ocsf(&svc_ev);
    assert_eq!(svc_ev.ocsf_class_uid(), None);
    assert_eq!(svc_proj.manifest.class_uid, None);
    assert_manifest_partition(svc_ev.record(), &svc_proj.manifest)?;
    assert_eq!(
        eligible_ocsf_class_uid(svc_ev.profile(), svc_ev.record()),
        None
    );

    // Legacy 0.1 compliance record also projects to a conformant OCSF 2003 event with disjoint manifest.
    let legacy_01 = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{DIG_A}"}}}}"#
    );
    let leg_ev = validate_evidence_schema_bytes(legacy_01.as_bytes(), sha256)?;
    let leg_proj = project_to_ocsf(&leg_ev);
    assert_eq!(leg_ev.ocsf_class_uid(), Some(2003));
    assert_eq!(leg_proj.manifest.class_uid, Some(2003));
    assert_manifest_partition(leg_ev.record(), &leg_proj.manifest)?;
    let leg_event = leg_proj.event.as_ref().ok_or("missing legacy event")?;
    validate_ocsf_event(leg_event, "compliance_finding", 2003, 2)?;
    assert_eq!(
        unmapped_string(leg_event, "munio_verification_state"),
        Some("unverified_schema_only")
    );

    // Authenticated adapted legacy records preserve `munio_original_signature_status` identically
    // through both `project_authenticated_to_ocsf` and `project_to_ocsf(auth.evidence())`.
    for (orig_check, expected_status_str) in [
        (
            munio_evidence::verifier::OriginalSignatureCheck::Verified,
            "verified",
        ),
        (
            munio_evidence::verifier::OriginalSignatureCheck::Unverifiable,
            "unverifiable",
        ),
    ] {
        let import_ctx = munio_evidence::verifier::LegacyImportContext {
            authority_source: munio_evidence::verifier::AuthoritySource::Server,
            executed_via: "server-connector".to_owned(),
            import_ref: "import-ref-ocsf".to_owned(),
            imported_at: "2026-12-01T01:00:00Z".to_owned(),
            importer: "server-connector:evidence-import".to_owned(),
            original_signature_check: orig_check,
            import_signer: "importer-01".to_owned(),
            import_algorithm: "ml-dsa-65".to_owned(),
            import_digest: DIG_C.to_owned(),
            import_signature_value: None,
        };
        let adapted = munio_evidence::verifier::adapt_legacy_01_to_02(
            legacy_01.as_bytes(),
            &import_ctx,
            sha256,
        )?;
        let encoded = adapted.to_canonical_string()?;
        let auth_imp =
            verify_evidence_authenticated(encoded.as_bytes(), sha256, &AcceptAllVerifier)?;
        let proj_auth = project_authenticated_to_ocsf(&auth_imp);
        let proj_plain = project_to_ocsf(auth_imp.evidence());
        assert_eq!(proj_auth, proj_plain);
        assert_manifest_partition(auth_imp.evidence().record(), &proj_auth.manifest)?;
        let ev_imp = proj_auth.event.as_ref().ok_or("missing adapted event")?;
        validate_ocsf_event(ev_imp, "compliance_finding", 2003, 2)?;
        assert_eq!(
            unmapped_string(ev_imp, "munio_verification_state"),
            Some("authenticated")
        );
        assert_eq!(
            unmapped_string(ev_imp, "munio_original_signature_status"),
            Some(expected_status_str)
        );
    }

    Ok(())
}

#[test]
fn ocsf_conformance_validator_rejects_illegal_keys_missing_required_type_mismatches_and_constraints()
-> Result<(), Box<dyn std::error::Error>> {
    let valid_vuln = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-neg","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-1"}},"profile":"vulnerability-finding","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"vulnerability_aliases":["CVE-2026-0001"],"advisory_source":{{"format":"csaf","document_id":"doc-1","revision":"1"}},"result":{{"status":"affected"}}}}"#
    );
    let ev = validate_evidence_schema_bytes(valid_vuln.as_bytes(), sha256)?;
    let base_event = project_to_ocsf(&ev).event.ok_or("missing base event")?;

    // 1. Illegal top-level attribute must be rejected.
    let mut bad_top = base_event.clone();
    if let JsonValue::Object(ref mut m) = bad_top {
        m.insert(
            "advisory_source".to_owned(),
            JsonValue::Object(BTreeMap::new()),
        );
    }
    assert!(validate_ocsf_event(&bad_top, "vulnerability_finding", 2002, 2).is_err());

    // 2. Missing required base_event attribute (`time`) must be rejected.
    let mut missing_time = base_event.clone();
    if let JsonValue::Object(ref mut m) = missing_time {
        m.remove("time");
    }
    assert!(validate_ocsf_event(&missing_time, "vulnerability_finding", 2002, 2).is_err());

    // 3. Violating vulnerability `just_one` (both `cve` and `cwe`) must be rejected.
    let mut bad_just_one = base_event;
    if let JsonValue::Object(ref mut m) = bad_just_one
        && let Some(JsonValue::Array(vulns)) = m.get_mut("vulnerabilities")
        && let Some(JsonValue::Object(v0)) = vulns.first_mut()
    {
        let mut cwe = BTreeMap::new();
        cwe.insert("uid".to_owned(), JsonValue::String("CWE-79".to_owned()));
        v0.insert("cwe".to_owned(), JsonValue::Object(cwe));
    }
    assert!(validate_ocsf_event(&bad_just_one, "vulnerability_finding", 2002, 2).is_err());

    // 4. OCSF 1.10.0 compliance.checks elements MUST be `check` objects, never raw strings.
    let valid_comp = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-comp-neg","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-1"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1","pack_id":"cis","pack_version":"1.0"}},"mappings":[],"result":{{"status":"pass","status_id":1}}}}"#
    );
    let comp_ev = validate_evidence_schema_bytes(valid_comp.as_bytes(), sha256)?;
    let comp_base = project_to_ocsf(&comp_ev)
        .event
        .ok_or("missing base compliance event")?;
    let mut bad_checks_strings = comp_base.clone();
    if let JsonValue::Object(ref mut m) = bad_checks_strings
        && let Some(JsonValue::Object(comp)) = m.get_mut("compliance")
    {
        comp.insert(
            "checks".to_owned(),
            JsonValue::Array(vec![JsonValue::String("cis:CIS-1".to_owned())]),
        );
    }
    assert!(validate_ocsf_event(&bad_checks_strings, "compliance_finding", 2003, 2).is_err());

    // 5. Illegal attribute inside nested `compliance.checks[0]` must be rejected.
    let mut bad_check_attr = comp_base.clone();
    if let JsonValue::Object(ref mut m) = bad_check_attr
        && let Some(JsonValue::Object(comp)) = m.get_mut("compliance")
        && let Some(JsonValue::Array(checks)) = comp.get_mut("checks")
        && let Some(JsonValue::Object(check0)) = checks.first_mut()
    {
        check0.insert("bogus_key".to_owned(), JsonValue::String("nope".to_owned()));
    }
    assert!(validate_ocsf_event(&bad_check_attr, "compliance_finding", 2003, 2).is_err());

    // 6. Invalid enum values on `severity_id` and `status_id` must be rejected by the schema.
    let mut bad_severity = comp_base.clone();
    if let JsonValue::Object(ref mut m) = bad_severity {
        m.insert("severity_id".to_owned(), JsonValue::Int(42));
    }
    assert!(validate_ocsf_event(&bad_severity, "compliance_finding", 2003, 2).is_err());

    let mut bad_status = comp_base.clone();
    if let JsonValue::Object(ref mut m) = bad_status {
        m.insert("status_id".to_owned(), JsonValue::Int(77));
    }
    assert!(validate_ocsf_event(&bad_status, "compliance_finding", 2003, 2).is_err());

    // 7. Lowercase/mismatched compliance status caption must be rejected by OCSF conformance check.
    let mut bad_caption = comp_base;
    if let JsonValue::Object(ref mut m) = bad_caption
        && let Some(JsonValue::Object(comp)) = m.get_mut("compliance")
    {
        comp.insert("status".to_owned(), JsonValue::String("pass".to_owned()));
    }
    assert!(validate_ocsf_event(&bad_caption, "compliance_finding", 2003, 2).is_err());

    Ok(())
}

#[test]
fn ocsf_compliance_status_captions_conform_for_all_supported_status_ids()
-> Result<(), Box<dyn std::error::Error>> {
    for (native_status, status_id, expected_caption) in [
        ("unknown", 0, "Unknown"),
        ("pass", 1, "Pass"),
        ("warning", 2, "Warning"),
        ("fail", 3, "Fail"),
        ("other", 99, "Other"),
    ] {
        let json = format!(
            r#"{{"schema_version":"0.2","record_id":"rec-cap-{status_id}","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"}},"mappings":[],"result":{{"status":"{native_status}","status_id":{status_id}}}}}"#
        );
        let ev = validate_evidence_schema_bytes(json.as_bytes(), sha256)?;
        let proj = project_to_ocsf(&ev);
        let event = proj.event.as_ref().ok_or("missing compliance event")?;
        validate_ocsf_event(event, "compliance_finding", 2003, 2)?;
        if let JsonValue::Object(ev_map) = event
            && let Some(JsonValue::Object(comp)) = ev_map.get("compliance")
        {
            assert_eq!(
                comp.get("status"),
                Some(&JsonValue::String(expected_caption.to_owned()))
            );
            assert_eq!(comp.get("status_id"), Some(&JsonValue::Int(status_id)));
            if let Some(JsonValue::Array(checks)) = comp.get("checks")
                && let Some(JsonValue::Object(chk0)) = checks.first()
            {
                assert_eq!(
                    chk0.get("status"),
                    Some(&JsonValue::String(expected_caption.to_owned()))
                );
                assert_eq!(chk0.get("status_id"), Some(&JsonValue::Int(status_id)));
            } else {
                return Err("expected compliance.checks[0]".into());
            }
        } else {
            return Err("expected compliance object".into());
        }
    }
    Ok(())
}

#[test]
fn ocsf_fixture_matches_pinned_provenance_manifest() -> Result<(), Box<dyn std::error::Error>> {
    let actual_sha256 = sha256(OCSF_SCHEMA_JSON.as_bytes()).to_hex();
    assert_eq!(
        actual_sha256, PINNED_OCSF_FIXTURE_SHA256,
        "OCSF fixture SHA-256 drifted from pinned constant"
    );

    let prov = match mcj1::parse(OCSF_PROVENANCE_JSON)? {
        JsonValue::Object(map) => map,
        _ => return Err("provenance manifest must be a JSON object".into()),
    };
    let schema = load_schema_root()?;

    assert_eq!(
        prov.get("fixture_file"),
        Some(&JsonValue::String("ocsf-1.10.0-schema.json".to_owned()))
    );
    assert_eq!(
        prov.get("fixture_sha256"),
        Some(&JsonValue::String(actual_sha256))
    );
    assert_eq!(
        prov.get("schema_version"),
        Some(&JsonValue::String(OCSF_SCHEMA_VERSION.to_owned()))
    );
    assert_eq!(
        schema.get("ocsf_version"),
        Some(&JsonValue::String(OCSF_SCHEMA_VERSION.to_owned()))
    );

    let Some(JsonValue::Object(upstream)) = prov.get("upstream") else {
        return Err("missing upstream object in provenance manifest".into());
    };
    assert_eq!(
        upstream.get("repository"),
        Some(&JsonValue::String(
            "https://github.com/ocsf/ocsf-schema".to_owned()
        ))
    );
    assert_eq!(
        upstream.get("tag"),
        Some(&JsonValue::String("v1.10.0".to_owned()))
    );
    assert_eq!(
        upstream.get("commit"),
        Some(&JsonValue::String(
            "9695d9beb6565e2a1df49ded27d9bcbe55a38a43".to_owned()
        ))
    );
    assert_eq!(
        upstream.get("license"),
        Some(&JsonValue::String("Apache-2.0".to_owned()))
    );

    let extract_string_set = |val: Option<&JsonValue>| -> Result<BTreeSet<String>, String> {
        let Some(JsonValue::Array(items)) = val else {
            return Err("expected string array in provenance manifest".to_owned());
        };
        let mut out = BTreeSet::new();
        for item in items {
            let JsonValue::String(s) = item else {
                return Err("expected string element in provenance array".to_owned());
            };
            out.insert(s.clone());
        }
        Ok(out)
    };

    let selected_events = extract_string_set(prov.get("selected_events"))?;
    let selected_objects = extract_string_set(prov.get("selected_objects"))?;
    let Some(JsonValue::Object(schema_events)) = schema.get("events") else {
        return Err("missing events object in schema fixture".into());
    };
    let Some(JsonValue::Object(schema_objects)) = schema.get("objects") else {
        return Err("missing objects object in schema fixture".into());
    };
    let actual_events: BTreeSet<String> = schema_events.keys().cloned().collect();
    let actual_objects: BTreeSet<String> = schema_objects.keys().cloned().collect();
    assert_eq!(selected_events, actual_events);
    assert_eq!(selected_objects, actual_objects);

    let Some(JsonValue::Array(source_files)) = prov.get("source_files") else {
        return Err("missing source_files array in provenance manifest".into());
    };
    assert_eq!(
        source_files.len(),
        2 + selected_events.len() + selected_objects.len(),
        "source_files must enumerate version.json, dictionary.json, all selected events, and all selected objects"
    );
    let mut paths = BTreeSet::new();
    for entry in source_files {
        let JsonValue::Object(map) = entry else {
            return Err("source_files entry must be an object".into());
        };
        let Some(JsonValue::String(path)) = map.get("path") else {
            return Err("source_files entry missing path".into());
        };
        let Some(JsonValue::String(hash)) = map.get("sha256") else {
            return Err("source_files entry missing sha256".into());
        };
        let Some(JsonValue::Int(bytes)) = map.get("bytes") else {
            return Err("source_files entry missing bytes".into());
        };
        assert_eq!(hash.len(), 64, "invalid sha256 length for {path}");
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "sha256 must be lowercase hex for {path}"
        );
        assert!(*bytes > 0, "byte count must be positive for {path}");
        assert!(paths.insert(path.clone()), "duplicate source path {path}");
    }
    assert!(paths.contains("version.json"));
    assert!(paths.contains("dictionary.json"));

    Ok(())
}
