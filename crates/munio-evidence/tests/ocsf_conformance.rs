//! Pinned OCSF 1.10.0 schema conformance tests for `munio-evidence` projections.
//!
//! Validates every projected OCSF event (`2003` compliance_finding, `5001` inventory_info,
//! `2002` vulnerability_finding) against the vendored Apache-2.0 upstream OCSF `v1.10.0`
//! schema subset (`tests/fixtures/ocsf-1.10.0-schema.json`), checking inheritance chains,
//! required attributes, closed attribute sets (zero illegal top-level or nested keys),
//! enum memberships, `type_uid = class_uid * 100 + activity_id`, and `at_least_one` /
//! `just_one` constraints.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::sha256;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::ocsf::{
    OcsfProductMetadata, eligible_ocsf_class_uid, project_to_ocsf, project_to_ocsf_with_product,
};
use munio_evidence::verifier::validate_evidence_schema_bytes;

const OCSF_SCHEMA_JSON: &str = include_str!("fixtures/ocsf-1.10.0-schema.json");

struct ResolvedSchema {
    attributes: BTreeSet<String>,
    required: BTreeSet<String>,
    enums: BTreeMap<String, BTreeSet<i64>>,
    at_least_one: Vec<Vec<String>>,
    just_one: Vec<Vec<String>>,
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

fn validate_object_against_schema(
    obj: &BTreeMap<String, JsonValue>,
    schema: &ResolvedSchema,
    path: &str,
    skip_enum_keys: &[&str],
) -> Result<(), String> {
    for req in &schema.required {
        if !obj.contains_key(req) {
            return Err(format!("{path}: missing required attribute `{req}`"));
        }
    }
    for key in obj.keys() {
        if !schema.attributes.contains(key) {
            return Err(format!(
                "{path}: illegal attribute `{key}` not defined in OCSF 1.10.0"
            ));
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
            // OCSF dictionary defines 0 (Unknown) and 99 (Other) on sibling *_id enums.
            if !allowed.contains(n) && *n != 0 && *n != 99 {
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
    let JsonValue::Object(ev_map) = event else {
        return Err("OCSF event must be a JSON object".to_owned());
    };

    let event_schema = resolve_definition(events, expected_event_name)?;
    validate_object_against_schema(
        ev_map,
        &event_schema,
        expected_event_name,
        &["class_uid", "category_uid"],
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

    // Validate `metadata` and `metadata.product`.
    let Some(JsonValue::Object(meta)) = ev_map.get("metadata") else {
        return Err("metadata must be object".to_owned());
    };
    let meta_schema = resolve_definition(objects, "metadata")?;
    validate_object_against_schema(meta, &meta_schema, "metadata", &[])?;
    assert_eq!(
        meta.get("version"),
        Some(&JsonValue::String(OCSF_SCHEMA_VERSION.to_owned()))
    );
    let Some(JsonValue::Object(prod)) = meta.get("product") else {
        return Err("metadata.product must be object".to_owned());
    };
    let prod_schema = resolve_definition(objects, "product")?;
    validate_object_against_schema(prod, &prod_schema, "metadata.product", &[])?;

    // Validate class-specific nested objects.
    match expected_event_name {
        "compliance_finding" => {
            let Some(JsonValue::Object(fi)) = ev_map.get("finding_info") else {
                return Err("finding_info must be object".to_owned());
            };
            let fi_schema = resolve_definition(objects, "finding_info")?;
            validate_object_against_schema(fi, &fi_schema, "finding_info", &[])?;

            let Some(JsonValue::Object(comp)) = ev_map.get("compliance") else {
                return Err("compliance must be object".to_owned());
            };
            let comp_schema = resolve_definition(objects, "compliance")?;
            validate_object_against_schema(comp, &comp_schema, "compliance", &[])?;
        }
        "inventory_info" => {
            let Some(JsonValue::Object(dev)) = ev_map.get("device") else {
                return Err("device must be object".to_owned());
            };
            let dev_schema = resolve_definition(objects, "device")?;
            validate_object_against_schema(dev, &dev_schema, "device", &[])?;
        }
        "vulnerability_finding" => {
            let Some(JsonValue::Object(fi)) = ev_map.get("finding_info") else {
                return Err("finding_info must be object".to_owned());
            };
            let fi_schema = resolve_definition(objects, "finding_info")?;
            validate_object_against_schema(fi, &fi_schema, "finding_info", &[])?;

            let Some(JsonValue::Array(vulns)) = ev_map.get("vulnerabilities") else {
                return Err("vulnerabilities must be array".to_owned());
            };
            if vulns.is_empty() {
                return Err("vulnerabilities array must not be empty".to_owned());
            }
            let vuln_schema = resolve_definition(objects, "vulnerability")?;
            let cve_schema = resolve_definition(objects, "cve")?;
            let cwe_schema = resolve_definition(objects, "cwe")?;
            let adv_schema = resolve_definition(objects, "advisory")?;
            for (idx, item) in vulns.iter().enumerate() {
                let JsonValue::Object(vmap) = item else {
                    return Err(format!("vulnerabilities[{idx}] must be object"));
                };
                let vpath = format!("vulnerabilities[{idx}]");
                validate_object_against_schema(vmap, &vuln_schema, &vpath, &[])?;
                if let Some(JsonValue::Object(cve)) = vmap.get("cve") {
                    validate_object_against_schema(cve, &cve_schema, &format!("{vpath}.cve"), &[])?;
                }
                if let Some(JsonValue::Object(cwe)) = vmap.get("cwe") {
                    validate_object_against_schema(cwe, &cwe_schema, &format!("{vpath}.cwe"), &[])?;
                }
                if let Some(JsonValue::Object(adv)) = vmap.get("advisory") {
                    validate_object_against_schema(
                        adv,
                        &adv_schema,
                        &format!("{vpath}.advisory"),
                        &[],
                    )?;
                }
            }
        }
        other => return Err(format!("unexpected event class `{other}`")),
    }

    Ok(())
}

#[test]
fn projected_compliance_inventory_and_vulnerability_events_conform_to_ocsf_1_10_0()
-> Result<(), Box<dyn std::error::Error>> {
    let compliance_json = r#"{"schema_version":"0.2","record_id":"rec-comp-1","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sig-01"},"subject":{"kind":"asset","id":"asset-01"},"profile":"compliance-assessment","observation":{"method":"agent","collected_at":"2026-12-01T12:34:56.789Z"},"policy_revision_digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","check":{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"},"mappings":[{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0","indicative":true},{"framework":"ANSSI","framework_version":"2.0","control_id":"R1","mapping_version":"1.0"}],"result":{"status":"fail","status_id":3}}"#;
    let comp_ev = validate_evidence_schema_bytes(compliance_json.as_bytes(), sha256)?;
    let comp_proj = project_to_ocsf(&comp_ev);
    assert_eq!(comp_ev.ocsf_class_uid, comp_proj.manifest.class_uid);
    assert_eq!(comp_proj.manifest.class_uid, Some(2003));
    let comp_event = comp_proj.event.as_ref().ok_or("missing compliance event")?;
    validate_ocsf_event(comp_event, "compliance_finding", 2003, 2)?;

    let inventory_json = r#"{"schema_version":"0.2","record_id":"rec-inv-1","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sig-02"},"subject":{"kind":"device","id":"dev-01","name":"ward-ws-01","hostname":"ward-ws-01.hosp.local"},"profile":"inventory-observation","observation":{"method":"agent","collected_at":"2026-12-01T12:34:56+01:00"},"inventory_schema_version":"0.2","snapshot_digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789","result":{"status":"collected"}}"#;
    let inv_ev = validate_evidence_schema_bytes(inventory_json.as_bytes(), sha256)?;
    let inv_proj = project_to_ocsf(&inv_ev);
    assert_eq!(inv_ev.ocsf_class_uid, inv_proj.manifest.class_uid);
    assert_eq!(inv_proj.manifest.class_uid, Some(5001));
    let inv_event = inv_proj.event.as_ref().ok_or("missing inventory event")?;
    validate_ocsf_event(inv_event, "inventory_info", 5001, 5)?;

    let vuln_json = r#"{"schema_version":"0.2","record_id":"rec-vul-1","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sig-03"},"subject":{"kind":"asset","id":"asset-01"},"profile":"vulnerability-finding","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"vulnerability_aliases":["CVE-2026-12345","CWE-787","GHSA-abcd-efgh-ijkl"],"advisory_source":{"format":"csaf","document_id":"CSAF-2026-01","revision":"2"},"result":{"status":"affected"}}"#;
    let vuln_ev = validate_evidence_schema_bytes(vuln_json.as_bytes(), sha256)?;
    let vuln_proj = project_to_ocsf_with_product(
        &vuln_ev,
        &OcsfProductMetadata {
            name: "Munio".to_owned(),
            vendor_name: "Anattix".to_owned(),
            version: "0.1.0".to_owned(),
        },
    );
    assert_eq!(vuln_ev.ocsf_class_uid, vuln_proj.manifest.class_uid);
    assert_eq!(vuln_proj.manifest.class_uid, Some(2002));
    let vuln_event = vuln_proj.event.as_ref().ok_or("missing vuln event")?;
    validate_ocsf_event(vuln_event, "vulnerability_finding", 2002, 2)?;

    // Vulnerability finding with empty aliases still conforms via advisory_source.document_id.
    let vuln_adv_only = r#"{"schema_version":"0.2","record_id":"rec-vul-2","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sig-04"},"subject":{"kind":"asset","id":"asset-01"},"profile":"vulnerability-finding","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"vulnerability_aliases":[],"advisory_source":{"format":"csaf","document_id":"CSAF-2026-99","revision":"1"},"result":{"status":"affected"}}"#;
    let vuln_adv_ev = validate_evidence_schema_bytes(vuln_adv_only.as_bytes(), sha256)?;
    let vuln_adv_proj = project_to_ocsf(&vuln_adv_ev);
    assert_eq!(vuln_adv_ev.ocsf_class_uid, vuln_adv_proj.manifest.class_uid);
    assert_eq!(vuln_adv_proj.manifest.class_uid, Some(2002));
    let vuln_adv_event = vuln_adv_proj
        .event
        .as_ref()
        .ok_or("missing advisory-only vuln event")?;
    validate_ocsf_event(vuln_adv_event, "vulnerability_finding", 2002, 2)?;

    // Non-device inventory remains native-only in both metadata and projection.
    let service_inv = r#"{"schema_version":"0.2","record_id":"rec-inv-svc","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sig-05"},"subject":{"kind":"service","id":"svc-postgres"},"profile":"inventory-observation","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"inventory_schema_version":"0.2","snapshot_digest":"snap-1","result":{"status":"collected"}}"#;
    let svc_ev = validate_evidence_schema_bytes(service_inv.as_bytes(), sha256)?;
    let svc_proj = project_to_ocsf(&svc_ev);
    assert_eq!(svc_ev.ocsf_class_uid, None);
    assert_eq!(svc_proj.manifest.class_uid, None);
    assert_eq!(
        eligible_ocsf_class_uid(svc_ev.profile, &svc_ev.record),
        None
    );

    // Legacy 0.1 compliance record also projects to a conformant OCSF 2003 event.
    let legacy_01 = r#"{"tenant_id":"t1","asset":{"asset_id":"a1","aliases":[]},"policy_revision_digest":"p1","check":{"check_id":"c1","pack_id":"pk","pack_version":"0.1"},"mappings":[],"observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"},"result":{"ocsf_class_uid":2003,"status_id":1},"signature":{"signer":"s","algorithm":"a","digest":"d"}}"#;
    let leg_ev = validate_evidence_schema_bytes(legacy_01.as_bytes(), sha256)?;
    let leg_proj = project_to_ocsf(&leg_ev);
    assert_eq!(leg_ev.ocsf_class_uid, Some(2003));
    assert_eq!(leg_proj.manifest.class_uid, Some(2003));
    let leg_event = leg_proj.event.as_ref().ok_or("missing legacy event")?;
    validate_ocsf_event(leg_event, "compliance_finding", 2003, 2)?;

    Ok(())
}

#[test]
fn ocsf_conformance_validator_rejects_illegal_keys_missing_required_and_constraint_violations()
-> Result<(), Box<dyn std::error::Error>> {
    let valid_vuln = r#"{"schema_version":"0.2","record_id":"rec-neg","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native"},"critical_extensions":[],"signature":{"signer":"s","algorithm":"a","digest":"d"},"subject":{"kind":"asset","id":"asset-1"},"profile":"vulnerability-finding","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"vulnerability_aliases":["CVE-2026-0001"],"advisory_source":{"format":"csaf","document_id":"doc-1","revision":"1"},"result":{"status":"affected"}}"#;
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
    Ok(())
}
