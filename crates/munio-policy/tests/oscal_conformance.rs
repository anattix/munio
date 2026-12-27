//! Pinned NIST OSCAL 1.2.3 JSON Schema conformance tests for `munio-policy`.
//!
//! Validates complete `assessment-results` and companion `assessment-plan` documents emitted by
//! [`munio_policy::compliance::export_oscal_1_2_assessment_results`] against the verbatim
//! upstream NIST OSCAL `v1.2.3` Draft-07 JSON Schema release assets vendored under
//! `tests/fixtures/` with pinned SHA-256 digests and provenance metadata.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::try_sha256;
use munio_policy::compliance::{
    AdmittedCompliancePack, ComplianceCheckInput, ComplianceCheckStatus, ControlMapping,
    DistributionMode, DistributionRightsRecord, DistributionRightsRevocationChecker,
    DistributionRightsVerifier, MUNIO_OSCAL_NS, OSCAL_VERSION, OscalExportBundle,
    PackControlContent, admit_compliance_pack_with_revocation,
    compute_pack_control_manifest_digest, export_oscal_1_2_assessment_results,
};
use munio_policy::error::PolicyError;

const OSCAL_AP_SCHEMA_JSON: &str = include_str!("fixtures/oscal-1.2.3-assessment-plan-schema.json");
const OSCAL_AR_SCHEMA_JSON: &str =
    include_str!("fixtures/oscal-1.2.3-assessment-results-schema.json");
const OSCAL_PROVENANCE_JSON: &str = include_str!("fixtures/oscal-1.2.3-provenance.json");

const PINNED_AP_SCHEMA_SHA256: &str =
    "ea687b9d0ab1d84c9cb11ee0a5e22b17956fe892ee93f5acca937bef81d23ea2";
const PINNED_AR_SCHEMA_SHA256: &str =
    "4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c";

const MAX_SCHEMA_DEPTH: usize = 64;

const PATTERN_DATETIME_WITH_TZ: &str = r"^(((2000|2400|2800|(19|2[0-9](0[48]|[2468][048]|[13579][26])))-02-29)|(((19|2[0-9])[0-9]{2})-02-(0[1-9]|1[0-9]|2[0-8]))|(((19|2[0-9])[0-9]{2})-(0[13578]|10|12)-(0[1-9]|[12][0-9]|3[01]))|(((19|2[0-9])[0-9]{2})-(0[469]|11)-(0[1-9]|[12][0-9]|30)))T(2[0-3]|[01][0-9]):([0-5][0-9]):([0-5][0-9])(\.[0-9]+)?(Z|(-((0[0-9]|1[0-2]):00|0[39]:30)|\+((0[0-9]|1[0-4]):00|(0[34569]|10):30|(0[58]|12):45)))$";
const PATTERN_OSCAL_TOKEN: &str = r"^(\p{L}|_)(\p{L}|\p{N}|[.\-_])*$";
const PATTERN_EMAIL: &str = r"^.+@.+$";
const PATTERN_UUID_V4_V5: &str =
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[45][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$";
const PATTERN_BASE64: &str = r"^[0-9A-Za-z+/]+={0,2}$";
const PATTERN_NO_NEWLINE: &str = "^[^\n]+$";
const PATTERN_URI: &str = r"^[a-zA-Z][a-zA-Z0-9+\-.]+:.+$";
const PATTERN_NON_WHITESPACE_BOUNDED: &str = r"^\S(.*\S)?$";

const EXPORT_UUID_MULTI: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const EXPORT_UUID_SINGLE: &str = "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb";
const TEST_ISSUED_EPOCH: u64 = 1_790_000_000;
const TEST_NOW_EPOCH: u64 = 1_797_400_000;
const TEST_EXPIRY_EPOCH: u64 = 1_820_000_000;

struct Draft07Schema {
    root: BTreeMap<String, JsonValue>,
    definitions: BTreeMap<String, JsonValue>,
}

impl Draft07Schema {
    fn parse(raw: &str) -> Result<Self, String> {
        let parsed = mcj1::parse(raw).map_err(|e| format!("failed to parse JSON schema: {e}"))?;
        let JsonValue::Object(root) = parsed else {
            return Err("schema root must be a JSON object".to_owned());
        };
        let definitions = match root.get("definitions") {
            Some(JsonValue::Object(defs)) => defs.clone(),
            Some(_) => return Err("schema `definitions` must be a JSON object".to_owned()),
            None => BTreeMap::new(),
        };
        let schema = Self { root, definitions };
        schema.audit_supported_keywords(&JsonValue::Object(schema.root.clone()), "$", 0)?;
        Ok(schema)
    }

    /// Fail closed if the schema contains any Draft-07 keyword, `$ref` target, `pattern`,
    /// `format`, or `contentEncoding` not enforced by this validator.
    fn audit_supported_keywords(
        &self,
        node: &JsonValue,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(format!("schema exceeds maximum depth at {path}"));
        }
        let JsonValue::Object(obj) = node else {
            return Ok(());
        };
        for (key, value) in obj {
            match key.as_str() {
                "$schema" | "$id" | "$comment" | "title" | "description" | "required"
                | "minItems" | "minimum" | "enum" => {}
                "$ref" => {
                    let JsonValue::String(ref_str) = value else {
                        return Err(format!("non-string $ref at {path}"));
                    };
                    let Some(def_name) = ref_str.strip_prefix("#/definitions/") else {
                        return Err(format!(
                            "unsupported external or non-definition $ref `{ref_str}` at {path}"
                        ));
                    };
                    if !self.definitions.contains_key(def_name) {
                        return Err(format!("unresolved $ref `{ref_str}` at {path}"));
                    }
                }
                "type" => match value {
                    JsonValue::String(t) if is_supported_json_type(t) => {}
                    JsonValue::Array(arr)
                        if arr.iter().all(
                            |v| matches!(v, JsonValue::String(t) if is_supported_json_type(t)),
                        ) => {}
                    _ => return Err(format!("unsupported `type` declaration at {path}")),
                },
                "additionalProperties" => match value {
                    JsonValue::Bool(_) => {}
                    JsonValue::Object(_) => {
                        self.audit_supported_keywords(
                            value,
                            &format!("{path}.additionalProperties"),
                            depth + 1,
                        )?;
                    }
                    _ => return Err(format!("invalid `additionalProperties` at {path}")),
                },
                "properties" | "definitions" => {
                    let JsonValue::Object(map) = value else {
                        return Err(format!("non-object `{key}` at {path}"));
                    };
                    for (child_name, child_schema) in map {
                        self.audit_supported_keywords(
                            child_schema,
                            &format!("{path}.{key}.{child_name}"),
                            depth + 1,
                        )?;
                    }
                }
                "items" => {
                    let JsonValue::Object(_) = value else {
                        return Err(format!("non-object `items` schema at {path}"));
                    };
                    self.audit_supported_keywords(value, &format!("{path}.items"), depth + 1)?;
                }
                "allOf" | "anyOf" => {
                    let JsonValue::Array(branches) = value else {
                        return Err(format!("non-array `{key}` at {path}"));
                    };
                    for (idx, branch) in branches.iter().enumerate() {
                        self.audit_supported_keywords(
                            branch,
                            &format!("{path}.{key}[{idx}]"),
                            depth + 1,
                        )?;
                    }
                }
                "pattern" => {
                    let JsonValue::String(pat) = value else {
                        return Err(format!("non-string `pattern` at {path}"));
                    };
                    if !is_supported_pattern(pat) {
                        return Err(format!("unsupported schema pattern `{pat}` at {path}"));
                    }
                }
                "format" => {
                    let JsonValue::String(fmt) = value else {
                        return Err(format!("non-string `format` at {path}"));
                    };
                    if !matches!(
                        fmt.as_str(),
                        "date-time" | "email" | "uri" | "uri-reference"
                    ) {
                        return Err(format!("unsupported schema format `{fmt}` at {path}"));
                    }
                }
                "contentEncoding" => {
                    let JsonValue::String(enc) = value else {
                        return Err(format!("non-string `contentEncoding` at {path}"));
                    };
                    if enc != "base64" {
                        return Err(format!(
                            "unsupported schema contentEncoding `{enc}` at {path}"
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "unsupported Draft-07 schema keyword `{other}` at {path}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate(&self, instance: &JsonValue) -> Result<(), String> {
        self.validate_node(&self.root, instance, "$", 0)
    }

    fn validate_node(
        &self,
        schema: &BTreeMap<String, JsonValue>,
        instance: &JsonValue,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(format!("validation depth limit exceeded at {path}"));
        }

        // Draft-07: `$ref` resolves to the referenced target schema.
        if let Some(JsonValue::String(ref_str)) = schema.get("$ref") {
            let def_name = ref_str
                .strip_prefix("#/definitions/")
                .ok_or_else(|| format!("unsupported $ref `{ref_str}` at {path}"))?;
            let Some(JsonValue::Object(target)) = self.definitions.get(def_name) else {
                return Err(format!("unresolved $ref `{ref_str}` at {path}"));
            };
            return self.validate_node(target, instance, path, depth + 1);
        }

        if let Some(type_decl) = schema.get("type") {
            validate_type(type_decl, instance, path)?;
        }

        if let Some(JsonValue::Array(allowed)) = schema.get("enum")
            && !allowed.contains(instance)
        {
            return Err(format!(
                "{path}: value `{instance:?}` is not in schema enum"
            ));
        }

        if let Some(JsonValue::Array(branches)) = schema.get("allOf") {
            for (idx, branch) in branches.iter().enumerate() {
                let JsonValue::Object(branch_obj) = branch else {
                    return Err(format!("{path}: non-object allOf[{idx}] schema"));
                };
                self.validate_node(branch_obj, instance, path, depth + 1)?;
            }
        }

        if let Some(JsonValue::Array(branches)) = schema.get("anyOf") {
            let mut matched = false;
            let mut errors = Vec::new();
            for (idx, branch) in branches.iter().enumerate() {
                let JsonValue::Object(branch_obj) = branch else {
                    return Err(format!("{path}: non-object anyOf[{idx}] schema"));
                };
                match self.validate_node(branch_obj, instance, path, depth + 1) {
                    Ok(()) => {
                        matched = true;
                        break;
                    }
                    Err(err) => errors.push(format!("branch {idx}: {err}")),
                }
            }
            if !matched {
                return Err(format!(
                    "{path}: value did not match any `anyOf` branch ({})",
                    errors.join("; ")
                ));
            }
        }

        match instance {
            JsonValue::Object(obj) => self.validate_object(schema, obj, path, depth)?,
            JsonValue::Array(arr) => self.validate_array(schema, arr, path, depth)?,
            JsonValue::String(s) => validate_string(schema, s, path)?,
            JsonValue::Int(n) => {
                if let Some(JsonValue::Int(min_val)) = schema.get("minimum")
                    && n < min_val
                {
                    return Err(format!("{path}: integer {n} is below minimum {min_val}"));
                }
            }
            JsonValue::Null | JsonValue::Bool(_) => {}
        }

        Ok(())
    }

    fn validate_object(
        &self,
        schema: &BTreeMap<String, JsonValue>,
        obj: &BTreeMap<String, JsonValue>,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        if let Some(JsonValue::Array(required)) = schema.get("required") {
            for req in required {
                let JsonValue::String(req_key) = req else {
                    return Err(format!("{path}: non-string entry in `required`"));
                };
                if !obj.contains_key(req_key) {
                    return Err(format!("{path}: missing required property `{req_key}`"));
                }
            }
        }

        let props = match schema.get("properties") {
            Some(JsonValue::Object(map)) => Some(map),
            Some(_) => return Err(format!("{path}: `properties` must be a JSON object")),
            None => None,
        };

        for (key, val) in obj {
            let child_path = format!("{path}.{key}");
            if let Some(prop_map) = props
                && let Some(prop_schema) = prop_map.get(key)
            {
                let JsonValue::Object(prop_obj) = prop_schema else {
                    return Err(format!("{child_path}: property schema must be an object"));
                };
                self.validate_node(prop_obj, val, &child_path, depth + 1)?;
                continue;
            }

            match schema.get("additionalProperties") {
                Some(JsonValue::Bool(false)) => {
                    return Err(format!(
                        "{path}: unexpected additional property `{key}` forbidden by schema"
                    ));
                }
                Some(JsonValue::Object(add_schema)) => {
                    self.validate_node(add_schema, val, &child_path, depth + 1)?;
                }
                Some(JsonValue::Bool(true)) | None => {}
                Some(_) => return Err(format!("{path}: invalid `additionalProperties` schema")),
            }
        }

        Ok(())
    }

    fn validate_array(
        &self,
        schema: &BTreeMap<String, JsonValue>,
        arr: &[JsonValue],
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        if let Some(JsonValue::Int(min_items)) = schema.get("minItems") {
            let min_usize = usize::try_from(*min_items)
                .map_err(|_| format!("{path}: negative minItems {min_items}"))?;
            if arr.len() < min_usize {
                return Err(format!(
                    "{path}: array length {} is below minItems {min_usize}",
                    arr.len()
                ));
            }
        }

        if let Some(JsonValue::Object(item_schema)) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                self.validate_node(item_schema, item, &format!("{path}[{idx}]"), depth + 1)?;
            }
        }

        Ok(())
    }
}

fn is_supported_json_type(t: &str) -> bool {
    matches!(
        t,
        "object" | "array" | "string" | "integer" | "number" | "boolean" | "null"
    )
}

fn matches_json_type(expected: &str, value: &JsonValue) -> bool {
    match expected {
        "object" => matches!(value, JsonValue::Object(_)),
        "array" => matches!(value, JsonValue::Array(_)),
        "string" => matches!(value, JsonValue::String(_)),
        "integer" | "number" => matches!(value, JsonValue::Int(_)),
        "boolean" => matches!(value, JsonValue::Bool(_)),
        "null" => matches!(value, JsonValue::Null),
        _ => false,
    }
}

fn validate_type(type_decl: &JsonValue, instance: &JsonValue, path: &str) -> Result<(), String> {
    match type_decl {
        JsonValue::String(expected) => {
            if !matches_json_type(expected, instance) {
                return Err(format!(
                    "{path}: expected JSON type `{expected}`, found `{instance:?}`"
                ));
            }
            Ok(())
        }
        JsonValue::Array(expected_list) => {
            for item in expected_list {
                if let JsonValue::String(expected) = item
                    && matches_json_type(expected, instance)
                {
                    return Ok(());
                }
            }
            Err(format!(
                "{path}: value `{instance:?}` did not match any declared type"
            ))
        }
        _ => Err(format!("{path}: invalid `type` schema declaration")),
    }
}

fn is_supported_pattern(pat: &str) -> bool {
    matches!(
        pat,
        PATTERN_DATETIME_WITH_TZ
            | PATTERN_OSCAL_TOKEN
            | PATTERN_EMAIL
            | PATTERN_UUID_V4_V5
            | PATTERN_BASE64
            | PATTERN_NO_NEWLINE
            | PATTERN_URI
            | PATTERN_NON_WHITESPACE_BOUNDED
    )
}

fn validate_string(
    schema: &BTreeMap<String, JsonValue>,
    value: &str,
    path: &str,
) -> Result<(), String> {
    if let Some(JsonValue::String(pat)) = schema.get("pattern")
        && !matches_oscal_pattern(pat, value)
    {
        return Err(format!(
            "{path}: string `{value}` does not match schema pattern `{pat}`"
        ));
    }

    if let Some(JsonValue::String(fmt)) = schema.get("format") {
        let valid = match fmt.as_str() {
            "date-time" => is_rfc3339_datetime_format(value),
            "email" => is_valid_email_format(value),
            "uri" => is_rfc3986_uri(value),
            "uri-reference" => is_rfc3986_uri_reference(value),
            other => return Err(format!("{path}: unsupported format `{other}`")),
        };
        if !valid {
            return Err(format!(
                "{path}: string `{value}` does not satisfy schema format `{fmt}`"
            ));
        }
    }

    if let Some(JsonValue::String(enc)) = schema.get("contentEncoding") {
        if enc != "base64" {
            return Err(format!("{path}: unsupported contentEncoding `{enc}`"));
        }
        if !is_valid_base64(value) {
            return Err(format!("{path}: string `{value}` is not valid base64"));
        }
    }

    Ok(())
}

fn matches_oscal_pattern(pattern: &str, value: &str) -> bool {
    match pattern {
        PATTERN_DATETIME_WITH_TZ => is_oscal_datetime_pattern(value),
        PATTERN_OSCAL_TOKEN => is_oscal_token_pattern(value),
        PATTERN_EMAIL => is_oscal_email_pattern(value),
        PATTERN_UUID_V4_V5 => is_oscal_uuid_v4_v5(value),
        PATTERN_BASE64 => is_valid_base64_pattern(value),
        PATTERN_NO_NEWLINE => !value.is_empty() && !value.contains('\n'),
        PATTERN_URI => is_oscal_uri_pattern(value),
        PATTERN_NON_WHITESPACE_BOUNDED => is_non_whitespace_bounded(value),
        _ => false,
    }
}

/// ECMAScript `LineTerminator` code points excluded by `.` in JSON Schema regexes.
fn is_ecmascript_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// ECMAScript `\s` (`WhiteSpace` | `LineTerminator`) code points per ECMA-262.
///
/// Includes `U+FEFF` (BOM) and Unicode `Zs` spaces, and excludes `U+0085` (NEL).
fn is_ecmascript_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

fn is_non_whitespace_bounded(s: &str) -> bool {
    if s.is_empty() || s.chars().any(is_ecmascript_line_terminator) {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    let Some(last) = s.chars().next_back() else {
        return false;
    };
    !is_ecmascript_whitespace(first) && !is_ecmascript_whitespace(last)
}

/// Unicode 17.0.0 `General_Category=L` (`Lu | Ll | Lt | Lm | Lo`) inclusive code-point ranges
/// for exact `\p{L}` matching in `PATTERN_OSCAL_TOKEN`.
const UNICODE_GC_L_RANGES: &[(u32, u32)] = &[
    (0x0041, 0x005A),
    (0x0061, 0x007A),
    (0x00AA, 0x00AA),
    (0x00B5, 0x00B5),
    (0x00BA, 0x00BA),
    (0x00C0, 0x00D6),
    (0x00D8, 0x00F6),
    (0x00F8, 0x02C1),
    (0x02C6, 0x02D1),
    (0x02E0, 0x02E4),
    (0x02EC, 0x02EC),
    (0x02EE, 0x02EE),
    (0x0370, 0x0374),
    (0x0376, 0x0377),
    (0x037A, 0x037D),
    (0x037F, 0x037F),
    (0x0386, 0x0386),
    (0x0388, 0x038A),
    (0x038C, 0x038C),
    (0x038E, 0x03A1),
    (0x03A3, 0x03F5),
    (0x03F7, 0x0481),
    (0x048A, 0x052F),
    (0x0531, 0x0556),
    (0x0559, 0x0559),
    (0x0560, 0x0588),
    (0x05D0, 0x05EA),
    (0x05EF, 0x05F2),
    (0x0620, 0x064A),
    (0x066E, 0x066F),
    (0x0671, 0x06D3),
    (0x06D5, 0x06D5),
    (0x06E5, 0x06E6),
    (0x06EE, 0x06EF),
    (0x06FA, 0x06FC),
    (0x06FF, 0x06FF),
    (0x0710, 0x0710),
    (0x0712, 0x072F),
    (0x074D, 0x07A5),
    (0x07B1, 0x07B1),
    (0x07CA, 0x07EA),
    (0x07F4, 0x07F5),
    (0x07FA, 0x07FA),
    (0x0800, 0x0815),
    (0x081A, 0x081A),
    (0x0824, 0x0824),
    (0x0828, 0x0828),
    (0x0840, 0x0858),
    (0x0860, 0x086A),
    (0x0870, 0x0887),
    (0x0889, 0x088F),
    (0x08A0, 0x08C9),
    (0x0904, 0x0939),
    (0x093D, 0x093D),
    (0x0950, 0x0950),
    (0x0958, 0x0961),
    (0x0971, 0x0980),
    (0x0985, 0x098C),
    (0x098F, 0x0990),
    (0x0993, 0x09A8),
    (0x09AA, 0x09B0),
    (0x09B2, 0x09B2),
    (0x09B6, 0x09B9),
    (0x09BD, 0x09BD),
    (0x09CE, 0x09CE),
    (0x09DC, 0x09DD),
    (0x09DF, 0x09E1),
    (0x09F0, 0x09F1),
    (0x09FC, 0x09FC),
    (0x0A05, 0x0A0A),
    (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30),
    (0x0A32, 0x0A33),
    (0x0A35, 0x0A36),
    (0x0A38, 0x0A39),
    (0x0A59, 0x0A5C),
    (0x0A5E, 0x0A5E),
    (0x0A72, 0x0A74),
    (0x0A85, 0x0A8D),
    (0x0A8F, 0x0A91),
    (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0),
    (0x0AB2, 0x0AB3),
    (0x0AB5, 0x0AB9),
    (0x0ABD, 0x0ABD),
    (0x0AD0, 0x0AD0),
    (0x0AE0, 0x0AE1),
    (0x0AF9, 0x0AF9),
    (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28),
    (0x0B2A, 0x0B30),
    (0x0B32, 0x0B33),
    (0x0B35, 0x0B39),
    (0x0B3D, 0x0B3D),
    (0x0B5C, 0x0B5D),
    (0x0B5F, 0x0B61),
    (0x0B71, 0x0B71),
    (0x0B83, 0x0B83),
    (0x0B85, 0x0B8A),
    (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A),
    (0x0B9C, 0x0B9C),
    (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4),
    (0x0BA8, 0x0BAA),
    (0x0BAE, 0x0BB9),
    (0x0BD0, 0x0BD0),
    (0x0C05, 0x0C0C),
    (0x0C0E, 0x0C10),
    (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39),
    (0x0C3D, 0x0C3D),
    (0x0C58, 0x0C5A),
    (0x0C5C, 0x0C5D),
    (0x0C60, 0x0C61),
    (0x0C80, 0x0C80),
    (0x0C85, 0x0C8C),
    (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3),
    (0x0CB5, 0x0CB9),
    (0x0CBD, 0x0CBD),
    (0x0CDC, 0x0CDE),
    (0x0CE0, 0x0CE1),
    (0x0CF1, 0x0CF2),
    (0x0D04, 0x0D0C),
    (0x0D0E, 0x0D10),
    (0x0D12, 0x0D3A),
    (0x0D3D, 0x0D3D),
    (0x0D4E, 0x0D4E),
    (0x0D54, 0x0D56),
    (0x0D5F, 0x0D61),
    (0x0D7A, 0x0D7F),
    (0x0D85, 0x0D96),
    (0x0D9A, 0x0DB1),
    (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6),
    (0x0E01, 0x0E30),
    (0x0E32, 0x0E33),
    (0x0E40, 0x0E46),
    (0x0E81, 0x0E82),
    (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A),
    (0x0E8C, 0x0EA3),
    (0x0EA5, 0x0EA5),
    (0x0EA7, 0x0EB0),
    (0x0EB2, 0x0EB3),
    (0x0EBD, 0x0EBD),
    (0x0EC0, 0x0EC4),
    (0x0EC6, 0x0EC6),
    (0x0EDC, 0x0EDF),
    (0x0F00, 0x0F00),
    (0x0F40, 0x0F47),
    (0x0F49, 0x0F6C),
    (0x0F88, 0x0F8C),
    (0x1000, 0x102A),
    (0x103F, 0x103F),
    (0x1050, 0x1055),
    (0x105A, 0x105D),
    (0x1061, 0x1061),
    (0x1065, 0x1066),
    (0x106E, 0x1070),
    (0x1075, 0x1081),
    (0x108E, 0x108E),
    (0x10A0, 0x10C5),
    (0x10C7, 0x10C7),
    (0x10CD, 0x10CD),
    (0x10D0, 0x10FA),
    (0x10FC, 0x1248),
    (0x124A, 0x124D),
    (0x1250, 0x1256),
    (0x1258, 0x1258),
    (0x125A, 0x125D),
    (0x1260, 0x1288),
    (0x128A, 0x128D),
    (0x1290, 0x12B0),
    (0x12B2, 0x12B5),
    (0x12B8, 0x12BE),
    (0x12C0, 0x12C0),
    (0x12C2, 0x12C5),
    (0x12C8, 0x12D6),
    (0x12D8, 0x1310),
    (0x1312, 0x1315),
    (0x1318, 0x135A),
    (0x1380, 0x138F),
    (0x13A0, 0x13F5),
    (0x13F8, 0x13FD),
    (0x1401, 0x166C),
    (0x166F, 0x167F),
    (0x1681, 0x169A),
    (0x16A0, 0x16EA),
    (0x16F1, 0x16F8),
    (0x1700, 0x1711),
    (0x171F, 0x1731),
    (0x1740, 0x1751),
    (0x1760, 0x176C),
    (0x176E, 0x1770),
    (0x1780, 0x17B3),
    (0x17D7, 0x17D7),
    (0x17DC, 0x17DC),
    (0x1820, 0x1878),
    (0x1880, 0x1884),
    (0x1887, 0x18A8),
    (0x18AA, 0x18AA),
    (0x18B0, 0x18F5),
    (0x1900, 0x191E),
    (0x1950, 0x196D),
    (0x1970, 0x1974),
    (0x1980, 0x19AB),
    (0x19B0, 0x19C9),
    (0x1A00, 0x1A16),
    (0x1A20, 0x1A54),
    (0x1AA7, 0x1AA7),
    (0x1B05, 0x1B33),
    (0x1B45, 0x1B4C),
    (0x1B83, 0x1BA0),
    (0x1BAE, 0x1BAF),
    (0x1BBA, 0x1BE5),
    (0x1C00, 0x1C23),
    (0x1C4D, 0x1C4F),
    (0x1C5A, 0x1C7D),
    (0x1C80, 0x1C8A),
    (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CBF),
    (0x1CE9, 0x1CEC),
    (0x1CEE, 0x1CF3),
    (0x1CF5, 0x1CF6),
    (0x1CFA, 0x1CFA),
    (0x1D00, 0x1DBF),
    (0x1E00, 0x1F15),
    (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D),
    (0x1F50, 0x1F57),
    (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D),
    (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4),
    (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE),
    (0x1FC2, 0x1FC4),
    (0x1FC6, 0x1FCC),
    (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB),
    (0x1FE0, 0x1FEC),
    (0x1FF2, 0x1FF4),
    (0x1FF6, 0x1FFC),
    (0x2071, 0x2071),
    (0x207F, 0x207F),
    (0x2090, 0x209C),
    (0x2102, 0x2102),
    (0x2107, 0x2107),
    (0x210A, 0x2113),
    (0x2115, 0x2115),
    (0x2119, 0x211D),
    (0x2124, 0x2124),
    (0x2126, 0x2126),
    (0x2128, 0x2128),
    (0x212A, 0x212D),
    (0x212F, 0x2139),
    (0x213C, 0x213F),
    (0x2145, 0x2149),
    (0x214E, 0x214E),
    (0x2183, 0x2184),
    (0x2C00, 0x2CE4),
    (0x2CEB, 0x2CEE),
    (0x2CF2, 0x2CF3),
    (0x2D00, 0x2D25),
    (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D),
    (0x2D30, 0x2D67),
    (0x2D6F, 0x2D6F),
    (0x2D80, 0x2D96),
    (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6),
    (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6),
    (0x2DD8, 0x2DDE),
    (0x2E2F, 0x2E2F),
    (0x3005, 0x3006),
    (0x3031, 0x3035),
    (0x303B, 0x303C),
    (0x3041, 0x3096),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FC, 0x30FF),
    (0x3105, 0x312F),
    (0x3131, 0x318E),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0xA48C),
    (0xA4D0, 0xA4FD),
    (0xA500, 0xA60C),
    (0xA610, 0xA61F),
    (0xA62A, 0xA62B),
    (0xA640, 0xA66E),
    (0xA67F, 0xA69D),
    (0xA6A0, 0xA6E5),
    (0xA717, 0xA71F),
    (0xA722, 0xA788),
    (0xA78B, 0xA7DC),
    (0xA7F1, 0xA801),
    (0xA803, 0xA805),
    (0xA807, 0xA80A),
    (0xA80C, 0xA822),
    (0xA840, 0xA873),
    (0xA882, 0xA8B3),
    (0xA8F2, 0xA8F7),
    (0xA8FB, 0xA8FB),
    (0xA8FD, 0xA8FE),
    (0xA90A, 0xA925),
    (0xA930, 0xA946),
    (0xA960, 0xA97C),
    (0xA984, 0xA9B2),
    (0xA9CF, 0xA9CF),
    (0xA9E0, 0xA9E4),
    (0xA9E6, 0xA9EF),
    (0xA9FA, 0xA9FE),
    (0xAA00, 0xAA28),
    (0xAA40, 0xAA42),
    (0xAA44, 0xAA4B),
    (0xAA60, 0xAA76),
    (0xAA7A, 0xAA7A),
    (0xAA7E, 0xAAAF),
    (0xAAB1, 0xAAB1),
    (0xAAB5, 0xAAB6),
    (0xAAB9, 0xAABD),
    (0xAAC0, 0xAAC0),
    (0xAAC2, 0xAAC2),
    (0xAADB, 0xAADD),
    (0xAAE0, 0xAAEA),
    (0xAAF2, 0xAAF4),
    (0xAB01, 0xAB06),
    (0xAB09, 0xAB0E),
    (0xAB11, 0xAB16),
    (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E),
    (0xAB30, 0xAB5A),
    (0xAB5C, 0xAB69),
    (0xAB70, 0xABE2),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9),
    (0xFB00, 0xFB06),
    (0xFB13, 0xFB17),
    (0xFB1D, 0xFB1D),
    (0xFB1F, 0xFB28),
    (0xFB2A, 0xFB36),
    (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41),
    (0xFB43, 0xFB44),
    (0xFB46, 0xFBB1),
    (0xFBD3, 0xFD3D),
    (0xFD50, 0xFD8F),
    (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDFB),
    (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC),
    (0xFF21, 0xFF3A),
    (0xFF41, 0xFF5A),
    (0xFF66, 0xFFBE),
    (0xFFC2, 0xFFC7),
    (0xFFCA, 0xFFCF),
    (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B),
    (0x1000D, 0x10026),
    (0x10028, 0x1003A),
    (0x1003C, 0x1003D),
    (0x1003F, 0x1004D),
    (0x10050, 0x1005D),
    (0x10080, 0x100FA),
    (0x10280, 0x1029C),
    (0x102A0, 0x102D0),
    (0x10300, 0x1031F),
    (0x1032D, 0x10340),
    (0x10342, 0x10349),
    (0x10350, 0x10375),
    (0x10380, 0x1039D),
    (0x103A0, 0x103C3),
    (0x103C8, 0x103CF),
    (0x10400, 0x1049D),
    (0x104B0, 0x104D3),
    (0x104D8, 0x104FB),
    (0x10500, 0x10527),
    (0x10530, 0x10563),
    (0x10570, 0x1057A),
    (0x1057C, 0x1058A),
    (0x1058C, 0x10592),
    (0x10594, 0x10595),
    (0x10597, 0x105A1),
    (0x105A3, 0x105B1),
    (0x105B3, 0x105B9),
    (0x105BB, 0x105BC),
    (0x105C0, 0x105F3),
    (0x10600, 0x10736),
    (0x10740, 0x10755),
    (0x10760, 0x10767),
    (0x10780, 0x10785),
    (0x10787, 0x107B0),
    (0x107B2, 0x107BA),
    (0x10800, 0x10805),
    (0x10808, 0x10808),
    (0x1080A, 0x10835),
    (0x10837, 0x10838),
    (0x1083C, 0x1083C),
    (0x1083F, 0x10855),
    (0x10860, 0x10876),
    (0x10880, 0x1089E),
    (0x108E0, 0x108F2),
    (0x108F4, 0x108F5),
    (0x10900, 0x10915),
    (0x10920, 0x10939),
    (0x10940, 0x10959),
    (0x10980, 0x109B7),
    (0x109BE, 0x109BF),
    (0x10A00, 0x10A00),
    (0x10A10, 0x10A13),
    (0x10A15, 0x10A17),
    (0x10A19, 0x10A35),
    (0x10A60, 0x10A7C),
    (0x10A80, 0x10A9C),
    (0x10AC0, 0x10AC7),
    (0x10AC9, 0x10AE4),
    (0x10B00, 0x10B35),
    (0x10B40, 0x10B55),
    (0x10B60, 0x10B72),
    (0x10B80, 0x10B91),
    (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2),
    (0x10CC0, 0x10CF2),
    (0x10D00, 0x10D23),
    (0x10D4A, 0x10D65),
    (0x10D6F, 0x10D85),
    (0x10E80, 0x10EA9),
    (0x10EB0, 0x10EB1),
    (0x10EC2, 0x10EC7),
    (0x10F00, 0x10F1C),
    (0x10F27, 0x10F27),
    (0x10F30, 0x10F45),
    (0x10F70, 0x10F81),
    (0x10FB0, 0x10FC4),
    (0x10FE0, 0x10FF6),
    (0x11003, 0x11037),
    (0x11071, 0x11072),
    (0x11075, 0x11075),
    (0x11083, 0x110AF),
    (0x110D0, 0x110E8),
    (0x11103, 0x11126),
    (0x11144, 0x11144),
    (0x11147, 0x11147),
    (0x11150, 0x11172),
    (0x11176, 0x11176),
    (0x11183, 0x111B2),
    (0x111C1, 0x111C4),
    (0x111DA, 0x111DA),
    (0x111DC, 0x111DC),
    (0x11200, 0x11211),
    (0x11213, 0x1122B),
    (0x1123F, 0x11240),
    (0x11280, 0x11286),
    (0x11288, 0x11288),
    (0x1128A, 0x1128D),
    (0x1128F, 0x1129D),
    (0x1129F, 0x112A8),
    (0x112B0, 0x112DE),
    (0x11305, 0x1130C),
    (0x1130F, 0x11310),
    (0x11313, 0x11328),
    (0x1132A, 0x11330),
    (0x11332, 0x11333),
    (0x11335, 0x11339),
    (0x1133D, 0x1133D),
    (0x11350, 0x11350),
    (0x1135D, 0x11361),
    (0x11380, 0x11389),
    (0x1138B, 0x1138B),
    (0x1138E, 0x1138E),
    (0x11390, 0x113B5),
    (0x113B7, 0x113B7),
    (0x113D1, 0x113D1),
    (0x113D3, 0x113D3),
    (0x11400, 0x11434),
    (0x11447, 0x1144A),
    (0x1145F, 0x11461),
    (0x11480, 0x114AF),
    (0x114C4, 0x114C5),
    (0x114C7, 0x114C7),
    (0x11580, 0x115AE),
    (0x115D8, 0x115DB),
    (0x11600, 0x1162F),
    (0x11644, 0x11644),
    (0x11680, 0x116AA),
    (0x116B8, 0x116B8),
    (0x11700, 0x1171A),
    (0x11740, 0x11746),
    (0x11800, 0x1182B),
    (0x118A0, 0x118DF),
    (0x118FF, 0x11906),
    (0x11909, 0x11909),
    (0x1190C, 0x11913),
    (0x11915, 0x11916),
    (0x11918, 0x1192F),
    (0x1193F, 0x1193F),
    (0x11941, 0x11941),
    (0x119A0, 0x119A7),
    (0x119AA, 0x119D0),
    (0x119E1, 0x119E1),
    (0x119E3, 0x119E3),
    (0x11A00, 0x11A00),
    (0x11A0B, 0x11A32),
    (0x11A3A, 0x11A3A),
    (0x11A50, 0x11A50),
    (0x11A5C, 0x11A89),
    (0x11A9D, 0x11A9D),
    (0x11AB0, 0x11AF8),
    (0x11BC0, 0x11BE0),
    (0x11C00, 0x11C08),
    (0x11C0A, 0x11C2E),
    (0x11C40, 0x11C40),
    (0x11C72, 0x11C8F),
    (0x11D00, 0x11D06),
    (0x11D08, 0x11D09),
    (0x11D0B, 0x11D30),
    (0x11D46, 0x11D46),
    (0x11D60, 0x11D65),
    (0x11D67, 0x11D68),
    (0x11D6A, 0x11D89),
    (0x11D98, 0x11D98),
    (0x11DB0, 0x11DDB),
    (0x11EE0, 0x11EF2),
    (0x11F02, 0x11F02),
    (0x11F04, 0x11F10),
    (0x11F12, 0x11F33),
    (0x11FB0, 0x11FB0),
    (0x12000, 0x12399),
    (0x12480, 0x12543),
    (0x12F90, 0x12FF0),
    (0x13000, 0x1342F),
    (0x13441, 0x13446),
    (0x13460, 0x143FA),
    (0x14400, 0x14646),
    (0x16100, 0x1611D),
    (0x16800, 0x16A38),
    (0x16A40, 0x16A5E),
    (0x16A70, 0x16ABE),
    (0x16AD0, 0x16AED),
    (0x16B00, 0x16B2F),
    (0x16B40, 0x16B43),
    (0x16B63, 0x16B77),
    (0x16B7D, 0x16B8F),
    (0x16D40, 0x16D6C),
    (0x16E40, 0x16E7F),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F00, 0x16F4A),
    (0x16F50, 0x16F50),
    (0x16F93, 0x16F9F),
    (0x16FE0, 0x16FE1),
    (0x16FE3, 0x16FE3),
    (0x16FF2, 0x16FF3),
    (0x17000, 0x18CD5),
    (0x18CFF, 0x18D1E),
    (0x18D80, 0x18DF2),
    (0x1AFF0, 0x1AFF3),
    (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B122),
    (0x1B132, 0x1B132),
    (0x1B150, 0x1B152),
    (0x1B155, 0x1B155),
    (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB),
    (0x1BC00, 0x1BC6A),
    (0x1BC70, 0x1BC7C),
    (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99),
    (0x1D400, 0x1D454),
    (0x1D456, 0x1D49C),
    (0x1D49E, 0x1D49F),
    (0x1D4A2, 0x1D4A2),
    (0x1D4A5, 0x1D4A6),
    (0x1D4A9, 0x1D4AC),
    (0x1D4AE, 0x1D4B9),
    (0x1D4BB, 0x1D4BB),
    (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505),
    (0x1D507, 0x1D50A),
    (0x1D50D, 0x1D514),
    (0x1D516, 0x1D51C),
    (0x1D51E, 0x1D539),
    (0x1D53B, 0x1D53E),
    (0x1D540, 0x1D544),
    (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550),
    (0x1D552, 0x1D6A5),
    (0x1D6A8, 0x1D6C0),
    (0x1D6C2, 0x1D6DA),
    (0x1D6DC, 0x1D6FA),
    (0x1D6FC, 0x1D714),
    (0x1D716, 0x1D734),
    (0x1D736, 0x1D74E),
    (0x1D750, 0x1D76E),
    (0x1D770, 0x1D788),
    (0x1D78A, 0x1D7A8),
    (0x1D7AA, 0x1D7C2),
    (0x1D7C4, 0x1D7CB),
    (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A),
    (0x1E030, 0x1E06D),
    (0x1E100, 0x1E12C),
    (0x1E137, 0x1E13D),
    (0x1E14E, 0x1E14E),
    (0x1E290, 0x1E2AD),
    (0x1E2C0, 0x1E2EB),
    (0x1E4D0, 0x1E4EB),
    (0x1E5D0, 0x1E5ED),
    (0x1E5F0, 0x1E5F0),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6E2),
    (0x1E6E4, 0x1E6E5),
    (0x1E6E7, 0x1E6ED),
    (0x1E6F0, 0x1E6F4),
    (0x1E6FE, 0x1E6FF),
    (0x1E7E0, 0x1E7E6),
    (0x1E7E8, 0x1E7EB),
    (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE),
    (0x1E800, 0x1E8C4),
    (0x1E900, 0x1E943),
    (0x1E94B, 0x1E94B),
    (0x1EE00, 0x1EE03),
    (0x1EE05, 0x1EE1F),
    (0x1EE21, 0x1EE22),
    (0x1EE24, 0x1EE24),
    (0x1EE27, 0x1EE27),
    (0x1EE29, 0x1EE32),
    (0x1EE34, 0x1EE37),
    (0x1EE39, 0x1EE39),
    (0x1EE3B, 0x1EE3B),
    (0x1EE42, 0x1EE42),
    (0x1EE47, 0x1EE47),
    (0x1EE49, 0x1EE49),
    (0x1EE4B, 0x1EE4B),
    (0x1EE4D, 0x1EE4F),
    (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54),
    (0x1EE57, 0x1EE57),
    (0x1EE59, 0x1EE59),
    (0x1EE5B, 0x1EE5B),
    (0x1EE5D, 0x1EE5D),
    (0x1EE5F, 0x1EE5F),
    (0x1EE61, 0x1EE62),
    (0x1EE64, 0x1EE64),
    (0x1EE67, 0x1EE6A),
    (0x1EE6C, 0x1EE72),
    (0x1EE74, 0x1EE77),
    (0x1EE79, 0x1EE7C),
    (0x1EE7E, 0x1EE7E),
    (0x1EE80, 0x1EE89),
    (0x1EE8B, 0x1EE9B),
    (0x1EEA1, 0x1EEA3),
    (0x1EEA5, 0x1EEA9),
    (0x1EEAB, 0x1EEBB),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B81D),
    (0x2B820, 0x2CEAD),
    (0x2CEB0, 0x2EBE0),
    (0x2EBF0, 0x2EE5D),
    (0x2F800, 0x2FA1D),
    (0x30000, 0x3134A),
    (0x31350, 0x33479),
];

/// Unicode 17.0.0 `General_Category=N` (`Nd | Nl | No`) inclusive code-point ranges
/// for exact `\p{N}` matching in `PATTERN_OSCAL_TOKEN`.
const UNICODE_GC_N_RANGES: &[(u32, u32)] = &[
    (0x0030, 0x0039),
    (0x00B2, 0x00B3),
    (0x00B9, 0x00B9),
    (0x00BC, 0x00BE),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x09F4, 0x09F9),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0B72, 0x0B77),
    (0x0BE6, 0x0BF2),
    (0x0C66, 0x0C6F),
    (0x0C78, 0x0C7E),
    (0x0CE6, 0x0CEF),
    (0x0D58, 0x0D5E),
    (0x0D66, 0x0D78),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F33),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x1369, 0x137C),
    (0x16EE, 0x16F0),
    (0x17E0, 0x17E9),
    (0x17F0, 0x17F9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19DA),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2150, 0x2182),
    (0x2185, 0x2189),
    (0x2460, 0x249B),
    (0x24EA, 0x24FF),
    (0x2776, 0x2793),
    (0x2CFD, 0x2CFD),
    (0x3007, 0x3007),
    (0x3021, 0x3029),
    (0x3038, 0x303A),
    (0x3192, 0x3195),
    (0x3220, 0x3229),
    (0x3248, 0x324F),
    (0x3251, 0x325F),
    (0x3280, 0x3289),
    (0x32B1, 0x32BF),
    (0xA620, 0xA629),
    (0xA6E6, 0xA6EF),
    (0xA830, 0xA835),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x10107, 0x10133),
    (0x10140, 0x10178),
    (0x1018A, 0x1018B),
    (0x102E1, 0x102FB),
    (0x10320, 0x10323),
    (0x10341, 0x10341),
    (0x1034A, 0x1034A),
    (0x103D1, 0x103D5),
    (0x104A0, 0x104A9),
    (0x10858, 0x1085F),
    (0x10879, 0x1087F),
    (0x108A7, 0x108AF),
    (0x108FB, 0x108FF),
    (0x10916, 0x1091B),
    (0x109BC, 0x109BD),
    (0x109C0, 0x109CF),
    (0x109D2, 0x109FF),
    (0x10A40, 0x10A48),
    (0x10A7D, 0x10A7E),
    (0x10A9D, 0x10A9F),
    (0x10AEB, 0x10AEF),
    (0x10B58, 0x10B5F),
    (0x10B78, 0x10B7F),
    (0x10BA9, 0x10BAF),
    (0x10CFA, 0x10CFF),
    (0x10D30, 0x10D39),
    (0x10D40, 0x10D49),
    (0x10E60, 0x10E7E),
    (0x10F1D, 0x10F26),
    (0x10F51, 0x10F54),
    (0x10FC5, 0x10FCB),
    (0x11052, 0x1106F),
    (0x110F0, 0x110F9),
    (0x11136, 0x1113F),
    (0x111D0, 0x111D9),
    (0x111E1, 0x111F4),
    (0x112F0, 0x112F9),
    (0x11450, 0x11459),
    (0x114D0, 0x114D9),
    (0x11650, 0x11659),
    (0x116C0, 0x116C9),
    (0x116D0, 0x116E3),
    (0x11730, 0x1173B),
    (0x118E0, 0x118F2),
    (0x11950, 0x11959),
    (0x11BF0, 0x11BF9),
    (0x11C50, 0x11C6C),
    (0x11D50, 0x11D59),
    (0x11DA0, 0x11DA9),
    (0x11DE0, 0x11DE9),
    (0x11F50, 0x11F59),
    (0x11FC0, 0x11FD4),
    (0x12400, 0x1246E),
    (0x16130, 0x16139),
    (0x16A60, 0x16A69),
    (0x16AC0, 0x16AC9),
    (0x16B50, 0x16B59),
    (0x16B5B, 0x16B61),
    (0x16D70, 0x16D79),
    (0x16E80, 0x16E96),
    (0x16FF4, 0x16FF6),
    (0x1CCF0, 0x1CCF9),
    (0x1D2C0, 0x1D2D3),
    (0x1D2E0, 0x1D2F3),
    (0x1D360, 0x1D378),
    (0x1D7CE, 0x1D7FF),
    (0x1E140, 0x1E149),
    (0x1E2F0, 0x1E2F9),
    (0x1E4F0, 0x1E4F9),
    (0x1E5F1, 0x1E5FA),
    (0x1E8C7, 0x1E8CF),
    (0x1E950, 0x1E959),
    (0x1EC71, 0x1ECAB),
    (0x1ECAD, 0x1ECAF),
    (0x1ECB1, 0x1ECB4),
    (0x1ED01, 0x1ED2D),
    (0x1ED2F, 0x1ED3D),
    (0x1F100, 0x1F10C),
    (0x1FBF0, 0x1FBF9),
];

fn is_unicode_general_category(ranges: &[(u32, u32)], c: char) -> bool {
    let cp = u32::from(c);
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn is_oscal_token_pattern(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(is_unicode_general_category(UNICODE_GC_L_RANGES, first) || first == '_') {
        return false;
    }
    chars.all(|c| {
        is_unicode_general_category(UNICODE_GC_L_RANGES, c)
            || is_unicode_general_category(UNICODE_GC_N_RANGES, c)
            || matches!(c, '.' | '-' | '_')
    })
}

fn is_oscal_email_pattern(s: &str) -> bool {
    !s.chars().any(is_ecmascript_line_terminator)
        && s.char_indices()
            .skip(1)
            .any(|(idx, c)| c == '@' && idx + 1 < s.len())
}

fn is_valid_email_format(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if domain.contains('@')
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 255
    {
        return false;
    }
    let local_valid = local.split('.').all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'/'
                            | b'='
                            | b'?'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'{'
                            | b'|'
                            | b'}'
                            | b'~'
                    )
            })
    });
    let domain_valid = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    local_valid && domain_valid
}

fn is_oscal_uuid_v4_v5(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return false;
    }
    if !matches!(b[14], b'4' | b'5') {
        return false;
    }
    if !matches!(b[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B') {
        return false;
    }
    b.iter()
        .enumerate()
        .all(|(idx, byte)| matches!(idx, 8 | 13 | 18 | 23) || byte.is_ascii_hexdigit())
}

fn is_valid_base64_pattern(s: &str) -> bool {
    let trimmed = s.trim_end_matches('=');
    let pad = s.len() - trimmed.len();
    pad <= 2
        && !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_valid_base64(s: &str) -> bool {
    s.len().is_multiple_of(4) && is_valid_base64_pattern(s)
}

/// Exact match for `PATTERN_URI` (`^[a-zA-Z][a-zA-Z0-9+\-.]+:.+$`).
///
/// Kept distinct from RFC 3986 `format: "uri"`: the OSCAL schema pattern requires a scheme of at
/// least two characters and excludes ECMAScript line terminators via `.`.
fn is_oscal_uri_pattern(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    if scheme.len() < 2 || rest.is_empty() || rest.chars().any(is_ecmascript_line_terminator) {
        return false;
    }
    let bytes = scheme.as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_rfc3986_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

fn is_rfc3986_pct_stream(bytes: &[u8], allow_extra: impl Fn(u8) -> bool) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else if is_rfc3986_unreserved(b) || is_rfc3986_sub_delim(b) || allow_extra(b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

fn is_rfc3986_scheme(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_rfc3986_pchar_slice(s: &str) -> bool {
    is_rfc3986_pct_stream(s.as_bytes(), |b| b == b':' || b == b'@')
}

fn is_rfc3986_segment_nc(s: &str) -> bool {
    is_rfc3986_pct_stream(s.as_bytes(), |b| b == b'@')
}

fn is_rfc3986_query_or_fragment(s: &str) -> bool {
    is_rfc3986_pct_stream(s.as_bytes(), |b| matches!(b, b':' | b'@' | b'/' | b'?'))
}

fn is_rfc3986_dec_octet(s: &str) -> bool {
    let b = s.as_bytes();
    match b {
        [d] => d.is_ascii_digit(),
        [d1, d2] => (b'1'..=b'9').contains(d1) && d2.is_ascii_digit(),
        [b'1', d2, d3] => d2.is_ascii_digit() && d3.is_ascii_digit(),
        [b'2', d2, d3] => {
            ((b'0'..=b'4').contains(d2) && d3.is_ascii_digit())
                || (*d2 == b'5' && (b'0'..=b'5').contains(d3))
        }
        _ => false,
    }
}

fn is_rfc3986_ipv4(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        if !is_rfc3986_dec_octet(part) {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_rfc3986_h16(s: &str) -> bool {
    (1..=4).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn count_ipv6_side_groups(side: &str, allow_trailing_ipv4: bool) -> Option<usize> {
    if side.is_empty() {
        return Some(0);
    }
    let parts: Vec<&str> = side.split(':').collect();
    let last_idx = parts.len() - 1;
    let mut groups = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if idx == last_idx && allow_trailing_ipv4 && part.contains('.') {
            if !is_rfc3986_ipv4(part) {
                return None;
            }
            groups += 2;
        } else if is_rfc3986_h16(part) {
            groups += 1;
        } else {
            return None;
        }
    }
    Some(groups)
}

fn is_rfc3986_ipv6(s: &str) -> bool {
    if let Some((left, right)) = s.split_once("::") {
        if right.contains("::") {
            return false;
        }
        let Some(left_groups) = count_ipv6_side_groups(left, false) else {
            return false;
        };
        let Some(right_groups) = count_ipv6_side_groups(right, true) else {
            return false;
        };
        left_groups + right_groups <= 7
    } else {
        count_ipv6_side_groups(s, true) == Some(8)
    }
}

fn is_rfc3986_ipvfuture(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) else {
        return false;
    };
    let Some((ver, body)) = rest.split_once('.') else {
        return false;
    };
    !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_hexdigit())
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| is_rfc3986_unreserved(b) || is_rfc3986_sub_delim(b) || b == b':')
}

fn is_rfc3986_host(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        return is_rfc3986_ipv6(inner) || is_rfc3986_ipvfuture(inner);
    }
    if s.contains('[') || s.contains(']') {
        return false;
    }
    is_rfc3986_ipv4(s) || is_rfc3986_pct_stream(s.as_bytes(), |_| false)
}

fn is_rfc3986_authority(s: &str) -> bool {
    let hostport = if let Some((userinfo, rest)) = s.split_once('@') {
        if !is_rfc3986_pct_stream(userinfo.as_bytes(), |b| b == b':') {
            return false;
        }
        rest
    } else {
        s
    };

    if hostport.starts_with('[') {
        let Some(close) = hostport.find(']') else {
            return false;
        };
        let host = &hostport[..=close];
        let after = &hostport[close + 1..];
        let port_ok = match after.strip_prefix(':') {
            Some(port) => port.bytes().all(|b| b.is_ascii_digit()),
            None => after.is_empty(),
        };
        is_rfc3986_host(host) && port_ok
    } else if let Some((host, port)) = hostport.split_once(':') {
        is_rfc3986_host(host) && port.bytes().all(|b| b.is_ascii_digit())
    } else {
        is_rfc3986_host(hostport)
    }
}

fn split_rfc3986_query_and_fragment(s: &str) -> Option<&str> {
    let before_frag = if let Some((before, frag)) = s.split_once('#') {
        if !is_rfc3986_query_or_fragment(frag) {
            return None;
        }
        before
    } else {
        s
    };
    if let Some((before_query, query)) = before_frag.split_once('?') {
        if !is_rfc3986_query_or_fragment(query) {
            return None;
        }
        Some(before_query)
    } else {
        Some(before_frag)
    }
}

fn is_rfc3986_path_abempty(s: &str) -> bool {
    s.is_empty()
        || s.strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(is_rfc3986_pchar_slice))
}

fn is_rfc3986_authority_and_path(after_slashes: &str) -> bool {
    let (authority, path_abempty) = match after_slashes.find('/') {
        Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
        None => (after_slashes, ""),
    };
    is_rfc3986_authority(authority) && is_rfc3986_path_abempty(path_abempty)
}

fn is_rfc3986_path_absolute(after_slash: &str) -> bool {
    after_slash.is_empty()
        || (!after_slash.starts_with('/') && after_slash.split('/').all(is_rfc3986_pchar_slice))
}

fn is_rfc3986_hier_part(s: &str) -> bool {
    if let Some(after_slashes) = s.strip_prefix("//") {
        is_rfc3986_authority_and_path(after_slashes)
    } else if let Some(after_slash) = s.strip_prefix('/') {
        is_rfc3986_path_absolute(after_slash)
    } else if s.is_empty() {
        true
    } else {
        let mut segs = s.split('/');
        segs.next()
            .is_some_and(|first| !first.is_empty() && is_rfc3986_pchar_slice(first))
            && segs.all(is_rfc3986_pchar_slice)
    }
}

fn is_rfc3986_relative_part(s: &str) -> bool {
    if let Some(after_slashes) = s.strip_prefix("//") {
        is_rfc3986_authority_and_path(after_slashes)
    } else if let Some(after_slash) = s.strip_prefix('/') {
        is_rfc3986_path_absolute(after_slash)
    } else if s.is_empty() {
        true
    } else {
        let mut segs = s.split('/');
        segs.next()
            .is_some_and(|first| !first.is_empty() && is_rfc3986_segment_nc(first))
            && segs.all(is_rfc3986_pchar_slice)
    }
}

/// Full RFC 3986 `URI` grammar check for JSON Schema Draft-07 `format: "uri"`.
fn is_rfc3986_uri(s: &str) -> bool {
    let Some(before_qf) = split_rfc3986_query_and_fragment(s) else {
        return false;
    };
    let Some((scheme, hier)) = before_qf.split_once(':') else {
        return false;
    };
    is_rfc3986_scheme(scheme) && is_rfc3986_hier_part(hier)
}

/// Full RFC 3986 `URI-reference = URI / relative-ref` grammar check for `format: "uri-reference"`.
fn is_rfc3986_uri_reference(s: &str) -> bool {
    is_rfc3986_uri(s) || split_rfc3986_query_and_fragment(s).is_some_and(is_rfc3986_relative_part)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Exact match for the vendored NIST OSCAL 1.2.3 `PATTERN_DATETIME_WITH_TZ` regular expression.
///
/// Preserves the schema's exact leap-day branch
/// `(2000|2400|2800|(19|2[0-9](0[48]|[2468][048]|[13579][26])))-02-29` (rejecting four-digit
/// `19xx` leap years such as `1904-02-29` and century non-leap years such as `2100-02-29`, while
/// accepting `2000-02-29` and `2104-02-29`) and the schema's explicit timezone offset allowlist.
fn is_oscal_datetime_pattern(s: &str) -> bool {
    let Some((date, time_tz)) = s.split_once('T') else {
        return false;
    };

    let date_ok = if date == "19-02-29" {
        true
    } else {
        let db = date.as_bytes();
        if db.len() != 10 || db[4] != b'-' || db[7] != b'-' {
            false
        } else if let (Some(year), Some(month), Some(day)) = (
            parse_ascii_digits(&db[0..4]),
            parse_ascii_digits(&db[5..7]),
            parse_ascii_digits(&db[8..10]),
        ) {
            if !(1900..=2999).contains(&year) {
                false
            } else {
                match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => (1..=31).contains(&day),
                    4 | 6 | 9 | 11 => (1..=30).contains(&day),
                    2 if day == 29 => {
                        matches!(year, 2000 | 2400 | 2800)
                            || ((2000..=2999).contains(&year)
                                && year.is_multiple_of(4)
                                && !year.is_multiple_of(100))
                    }
                    2 => (1..=28).contains(&day),
                    _ => false,
                }
            }
        } else {
            false
        }
    };
    if !date_ok {
        return false;
    }

    let tb = time_tz.as_bytes();
    if tb.len() < 9 || tb[2] != b':' || tb[5] != b':' {
        return false;
    }
    let Some(hour) = parse_ascii_digits(&tb[0..2]) else {
        return false;
    };
    let Some(minute) = parse_ascii_digits(&tb[3..5]) else {
        return false;
    };
    let Some(second) = parse_ascii_digits(&tb[6..8]) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }

    let mut rest = &tb[8..];
    if rest.first() == Some(&b'.') {
        rest = &rest[1..];
        let frac_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return false;
        }
        rest = &rest[frac_len..];
    }

    if rest == b"Z" {
        return true;
    }
    if rest.len() != 6 || rest[3] != b':' {
        return false;
    }
    let Some(tz_h) = parse_ascii_digits(&rest[1..3]) else {
        return false;
    };
    let Some(tz_m) = parse_ascii_digits(&rest[4..6]) else {
        return false;
    };
    match rest[0] {
        b'-' => (tz_h <= 12 && tz_m == 0) || (matches!(tz_h, 3 | 9) && tz_m == 30),
        b'+' => {
            (tz_h <= 14 && tz_m == 0)
                || (matches!(tz_h, 3 | 4 | 5 | 6 | 9 | 10) && tz_m == 30)
                || (matches!(tz_h, 5 | 8 | 12) && tz_m == 45)
        }
        _ => false,
    }
}

/// Separate RFC 3339 Gregorian `date-time` format assertion for JSON Schema Draft-07
/// `format: "date-time"`.
fn is_rfc3339_datetime_format(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let Some(year) = parse_ascii_digits(&b[0..4]) else {
        return false;
    };
    let Some(month) = parse_ascii_digits(&b[5..7]) else {
        return false;
    };
    let Some(day) = parse_ascii_digits(&b[8..10]) else {
        return false;
    };
    let Some(hour) = parse_ascii_digits(&b[11..13]) else {
        return false;
    };
    let Some(minute) = parse_ascii_digits(&b[14..16]) else {
        return false;
    };
    let Some(second) = parse_ascii_digits(&b[17..19]) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    if !(1..=max_day).contains(&day) {
        return false;
    }

    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        rest = &rest[1..];
        let frac_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return false;
        }
        rest = &rest[frac_len..];
    }

    if rest == b"Z" || rest == b"z" {
        return true;
    }
    if rest.len() != 6 || !matches!(rest[0], b'+' | b'-') || rest[3] != b':' {
        return false;
    }
    let Some(tz_h) = parse_ascii_digits(&rest[1..3]) else {
        return false;
    };
    let Some(tz_m) = parse_ascii_digits(&rest[4..6]) else {
        return false;
    };
    tz_h <= 23 && tz_m <= 59
}

struct TestRightsVerifier {
    expected_reviewer: PrincipalId,
}

impl DistributionRightsVerifier for TestRightsVerifier {
    fn verify_rights_signature(
        &self,
        record: &DistributionRightsRecord,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError> {
        if record.reviewed_by != self.expected_reviewer {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "unexpected reviewer".to_owned(),
            ));
        }
        let expected_sig = compute_test_signature(payload_digest)?;
        if record.signature_bytes != expected_sig {
            return Err(PolicyError::ComplianceAdmissionDenied(
                "signature mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

struct NoRevocations;

impl DistributionRightsRevocationChecker for NoRevocations {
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

fn compute_test_signature(payload_digest: &Sha256Digest) -> Result<Vec<u8>, PolicyError> {
    let mut input = Vec::with_capacity(48);
    input.extend_from_slice(b"test-oscal-rights-sig:");
    input.extend_from_slice(payload_digest.as_bytes());
    let digest = try_sha256(&input).map_err(PolicyError::Digest)?;
    Ok(digest.as_bytes().to_vec())
}

fn admit_test_pack(
    pack_id: &str,
    framework_version: &str,
    record_id: &str,
    controls: &[PackControlContent<'_>],
) -> Result<AdmittedCompliancePack, Box<dyn std::error::Error>> {
    let reviewer = PrincipalId::parse("legal-reviewer")?;
    let verifier = TestRightsVerifier {
        expected_reviewer: reviewer.clone(),
    };
    let manifest_digest =
        compute_pack_control_manifest_digest(pack_id, framework_version, controls)?;
    let mut record = DistributionRightsRecord {
        record_id: record_id.to_owned(),
        tenant_id: None,
        pack_id: pack_id.to_owned(),
        framework_version: framework_version.to_owned(),
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        license_basis: "ID-only technical reference mapping".to_owned(),
        reviewed_by: reviewer,
        issued_at_epoch_seconds: TEST_ISSUED_EPOCH,
        expires_at_epoch_seconds: Some(TEST_EXPIRY_EPOCH),
        third_party_prose_redistributable: false,
        control_manifest_digest: manifest_digest,
        signature_bytes: Vec::new(),
    };
    let payload_digest = record.canonical_payload_digest()?;
    record.signature_bytes = compute_test_signature(&payload_digest)?;
    Ok(admit_compliance_pack_with_revocation(
        pack_id,
        Some(&record),
        &verifier,
        &NoRevocations,
        TEST_NOW_EPOCH,
        controls,
    )?)
}

fn build_multi_status_oscal_bundle() -> Result<OscalExportBundle, Box<dyn std::error::Error>> {
    let tenant_id = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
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
    let hds_pack = admit_test_pack(
        "hds-referentiel",
        "2.0",
        "rights-hds-oscal-1",
        &hds_controls,
    )?;
    let anssi_pack = admit_test_pack(
        "anssi-guides",
        "2024",
        "rights-anssi-oscal-1",
        &anssi_controls,
    )?;

    let checks = vec![
        ComplianceCheckInput {
            record_id: "rec-oscal-pass".to_owned(),
            tenant_id: tenant_id.clone(),
            asset_id: "node-clinic-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-oscal-pass")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "CHK.HDS.ENC.01".to_owned(),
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
            record_id: "rec-oscal-fail".to_owned(),
            tenant_id: tenant_id.clone(),
            asset_id: "node-clinic-02".to_owned(),
            policy_revision_digest: try_sha256(b"rev-oscal-fail")?,
            pack_id: "anssi-guides".to_owned(),
            pack_version: "2024".to_owned(),
            check_id: "CHK.ANSSI.TLS.01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:01:00Z".to_owned(),
            signer: "agent-clinic-02".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            status: ComplianceCheckStatus::Fail,
            mappings: vec![ControlMapping {
                framework: "ANSSI".to_owned(),
                framework_version: "2024".to_owned(),
                control_id: "ANSSI-2024-TLS-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
        },
        ComplianceCheckInput {
            record_id: "rec-oscal-na".to_owned(),
            tenant_id: tenant_id.clone(),
            asset_id: "node-clinic-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-oscal-na")?,
            pack_id: "anssi-guides".to_owned(),
            pack_version: "2024".to_owned(),
            check_id: "CHK.ANSSI.AUD.02".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:02:00Z".to_owned(),
            signer: "agent-clinic-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            status: ComplianceCheckStatus::NotApplicable,
            mappings: vec![ControlMapping {
                framework: "ANSSI".to_owned(),
                framework_version: "2024".to_owned(),
                control_id: "ANSSI-2024-AUD-02".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
        },
        ComplianceCheckInput {
            record_id: "rec-oscal-unknown".to_owned(),
            tenant_id: tenant_id.clone(),
            asset_id: "node-clinic-03".to_owned(),
            policy_revision_digest: try_sha256(b"rev-oscal-unknown")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "CHK.HDS.LOG.02".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:03:00Z".to_owned(),
            signer: "agent-clinic-03".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            status: ComplianceCheckStatus::Unknown,
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-LOG-02".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
        },
    ];

    Ok(export_oscal_1_2_assessment_results(
        EXPORT_UUID_MULTI,
        tenant_id,
        "2026-12-14T10:05:00Z",
        TEST_NOW_EPOCH,
        &checks,
        &[hds_pack, anssi_pack],
        &NoRevocations,
    )?)
}

fn require_obj<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, Box<dyn std::error::Error>> {
    match map.get(key) {
        Some(JsonValue::Object(obj)) => Ok(obj),
        other => Err(format!("expected JSON object at `{key}`, found {other:?}").into()),
    }
}

fn require_obj_mut<'a>(
    map: &'a mut BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a mut BTreeMap<String, JsonValue>, Box<dyn std::error::Error>> {
    match map.get_mut(key) {
        Some(JsonValue::Object(obj)) => Ok(obj),
        other => Err(format!("expected JSON object at `{key}`, found {other:?}").into()),
    }
}

fn require_arr<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a [JsonValue], Box<dyn std::error::Error>> {
    match map.get(key) {
        Some(JsonValue::Array(arr)) => Ok(arr.as_slice()),
        other => Err(format!("expected JSON array at `{key}`, found {other:?}").into()),
    }
}

fn require_arr_mut<'a>(
    map: &'a mut BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a mut Vec<JsonValue>, Box<dyn std::error::Error>> {
    match map.get_mut(key) {
        Some(JsonValue::Array(arr)) => Ok(arr),
        other => Err(format!("expected JSON array at `{key}`, found {other:?}").into()),
    }
}

fn require_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        other => Err(format!("expected JSON string at `{key}`, found {other:?}").into()),
    }
}

#[test]
fn oscal_1_2_schema_fixtures_match_pinned_digests_and_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let ap_sha = try_sha256(OSCAL_AP_SCHEMA_JSON.as_bytes())?.to_hex();
    let ar_sha = try_sha256(OSCAL_AR_SCHEMA_JSON.as_bytes())?.to_hex();
    assert_eq!(ap_sha, PINNED_AP_SCHEMA_SHA256);
    assert_eq!(ar_sha, PINNED_AR_SCHEMA_SHA256);

    let prov_val = mcj1::parse(OSCAL_PROVENANCE_JSON)?;
    let JsonValue::Object(prov) = prov_val else {
        return Err("provenance fixture must be a JSON object".into());
    };
    assert_eq!(require_str(&prov, "schema_version")?, OSCAL_VERSION);
    assert_eq!(
        require_str(&prov, "schema_standard")?,
        "http://json-schema.org/draft-07/schema#"
    );

    let source_files = require_arr(&prov, "source_files")?;
    assert_eq!(source_files.len(), 2);

    let mut seen_digests = BTreeMap::new();
    for entry in source_files {
        let JsonValue::Object(obj) = entry else {
            return Err("source_files entry must be an object".into());
        };
        let file = require_str(obj, "fixture_file")?;
        let digest = require_str(obj, "sha256")?;
        let Some(JsonValue::Int(bytes)) = obj.get("bytes") else {
            return Err("source_files entry must declare integer bytes".into());
        };
        seen_digests.insert(file.to_owned(), (digest.to_owned(), *bytes));
    }

    assert_eq!(
        seen_digests.get("oscal-1.2.3-assessment-plan-schema.json"),
        Some(&(
            PINNED_AP_SCHEMA_SHA256.to_owned(),
            i64::try_from(OSCAL_AP_SCHEMA_JSON.len())?
        ))
    );
    assert_eq!(
        seen_digests.get("oscal-1.2.3-assessment-results-schema.json"),
        Some(&(
            PINNED_AR_SCHEMA_SHA256.to_owned(),
            i64::try_from(OSCAL_AR_SCHEMA_JSON.len())?
        ))
    );

    // Ensure both schemas parse and contain zero unsupported keywords, external $refs, or patterns.
    let _ap_schema = Draft07Schema::parse(OSCAL_AP_SCHEMA_JSON)?;
    let _ar_schema = Draft07Schema::parse(OSCAL_AR_SCHEMA_JSON)?;
    Ok(())
}

#[test]
fn exported_oscal_1_2_assessment_results_and_plan_validate_against_released_schemas()
-> Result<(), Box<dyn std::error::Error>> {
    let ap_schema = Draft07Schema::parse(OSCAL_AP_SCHEMA_JSON)?;
    let ar_schema = Draft07Schema::parse(OSCAL_AR_SCHEMA_JSON)?;

    let bundle = build_multi_status_oscal_bundle()?;
    let ar_doc = mcj1::parse(&bundle.canonical_json)?;
    let ap_doc = mcj1::parse(&bundle.assessment_plan_canonical_json)?;

    ar_schema
        .validate(&ar_doc)
        .map_err(|e| format!("assessment-results failed OSCAL 1.2.3 schema validation: {e}"))?;
    ap_schema
        .validate(&ap_doc)
        .map_err(|e| format!("assessment-plan failed OSCAL 1.2.3 schema validation: {e}"))?;

    // Semantic cross-document linkage assertions alongside full schema conformance.
    let JsonValue::Object(ar_root) = &ar_doc else {
        return Err("assessment-results root must be object".into());
    };
    let JsonValue::Object(ap_root) = &ap_doc else {
        return Err("assessment-plan root must be object".into());
    };
    let ar = require_obj(ar_root, "assessment-results")?;
    let ap = require_obj(ap_root, "assessment-plan")?;

    let import_ap = require_obj(ar, "import-ap")?;
    let import_ap_href = require_str(import_ap, "href")?;
    let ap_res_uuid = import_ap_href
        .strip_prefix('#')
        .ok_or("import-ap.href must be a local back-matter fragment reference")?;
    let bm = require_obj(ar, "back-matter")?;
    let resources = require_arr(bm, "resources")?;
    let Some(JsonValue::Object(ap_res)) = resources.first() else {
        return Err("assessment-results back-matter must contain companion AP resource".into());
    };
    assert_eq!(require_str(ap_res, "uuid")?, ap_res_uuid);
    let rlinks = require_arr(ap_res, "rlinks")?;
    let Some(JsonValue::Object(rlink0)) = rlinks.first() else {
        return Err("AP back-matter resource must contain rlink".into());
    };
    assert_eq!(require_str(rlink0, "href")?, "assessment-plan.json");
    let hashes = require_arr(rlink0, "hashes")?;
    let Some(JsonValue::Object(hash0)) = hashes.first() else {
        return Err("AP rlink must contain SHA-256 hash".into());
    };
    assert_eq!(require_str(hash0, "algorithm")?, "SHA-256");
    assert_eq!(
        require_str(hash0, "value")?,
        try_sha256(bundle.assessment_plan_canonical_json.as_bytes())?.to_hex()
    );

    let ap_uuid = require_str(ap, "uuid")?;
    let ap_res_props = require_arr(ap_res, "props")?;
    let mut found_ap_uuid_prop = false;
    for prop in ap_res_props {
        if let JsonValue::Object(p) = prop
            && require_str(p, "name")? == "assessment-plan-uuid"
            && require_str(p, "ns")? == MUNIO_OSCAL_NS
            && require_str(p, "value")? == ap_uuid
        {
            found_ap_uuid_prop = true;
        }
    }
    assert!(
        found_ap_uuid_prop,
        "back-matter AP resource must carry assessment-plan-uuid prop matching AP document uuid"
    );

    // Verify OSCAL 1.2.3 finding.related-observations[].observation-uuid references emitted observations.
    let results = require_arr(ar, "results")?;
    let Some(JsonValue::Object(res0)) = results.first() else {
        return Err("assessment-results must contain a result object".into());
    };
    let observations = require_arr(res0, "observations")?;
    let mut emitted_obs_uuids = std::collections::BTreeSet::new();
    for obs in observations {
        let JsonValue::Object(obs_obj) = obs else {
            return Err("observation entry must be an object".into());
        };
        emitted_obs_uuids.insert(require_str(obs_obj, "uuid")?.to_owned());
    }
    let findings = require_arr(res0, "findings")?;
    assert_eq!(findings.len(), observations.len());
    for finding in findings {
        let JsonValue::Object(f_obj) = finding else {
            return Err("finding entry must be an object".into());
        };
        let rel_obs = require_arr(f_obj, "related-observations")?;
        assert_eq!(rel_obs.len(), 1);
        let JsonValue::Object(rel0) = &rel_obs[0] else {
            return Err("related-observations entry must be an object".into());
        };
        let obs_uuid = require_str(rel0, "observation-uuid")?;
        assert!(
            emitted_obs_uuids.contains(obs_uuid),
            "finding related-observations entry must resolve to an emitted observation uuid"
        );
    }

    // Also validate a minimal single-check export against both released schemas.
    let tenant_id = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
    let single_controls = [PackControlContent {
        control_id: "HDS-2.0-ENC-01",
        verbatim_third_party_prose: None,
    }];
    let single_pack = admit_test_pack(
        "hds-referentiel",
        "2.0",
        "rights-hds-oscal-single",
        &single_controls,
    )?;
    let single_bundle = export_oscal_1_2_assessment_results(
        EXPORT_UUID_SINGLE,
        tenant_id.clone(),
        "2026-12-14T11:00:00Z",
        TEST_NOW_EPOCH,
        &[ComplianceCheckInput {
            record_id: "rec-single".to_owned(),
            tenant_id,
            asset_id: "node-single-01".to_owned(),
            policy_revision_digest: try_sha256(b"rev-single")?,
            pack_id: "hds-referentiel".to_owned(),
            pack_version: "2.0".to_owned(),
            check_id: "CHK.SINGLE.01".to_owned(),
            collected_at_rfc3339: "2026-12-14T10:59:00Z".to_owned(),
            signer: "agent-single-01".to_owned(),
            signature_algorithm: "ml-dsa-65".to_owned(),
            status: ComplianceCheckStatus::Pass,
            mappings: vec![ControlMapping {
                framework: "HDS".to_owned(),
                framework_version: "2.0".to_owned(),
                control_id: "HDS-2.0-ENC-01".to_owned(),
                mapping_version: "1.0".to_owned(),
            }],
        }],
        &[single_pack],
        &NoRevocations,
    )?;
    ar_schema
        .validate(&mcj1::parse(&single_bundle.canonical_json)?)
        .map_err(|e| format!("single-check assessment-results failed schema validation: {e}"))?;
    ap_schema
        .validate(&mcj1::parse(&single_bundle.assessment_plan_canonical_json)?)
        .map_err(|e| format!("single-check assessment-plan failed schema validation: {e}"))?;

    Ok(())
}

fn assert_schema_rejected(
    schema: &Draft07Schema,
    doc: &JsonValue,
    expected_substring: &str,
    context: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match schema.validate(doc) {
        Ok(()) => Err(format!("{context}: expected schema validation error, got Ok").into()),
        Err(err) => {
            if !err.contains(expected_substring) {
                return Err(format!(
                    "{context}: expected error containing `{expected_substring}`, got `{err}`"
                )
                .into());
            }
            Ok(())
        }
    }
}

#[test]
fn deliberately_schema_invalid_oscal_exports_are_rejected() -> Result<(), Box<dyn std::error::Error>>
{
    let ap_schema = Draft07Schema::parse(OSCAL_AP_SCHEMA_JSON)?;
    let ar_schema = Draft07Schema::parse(OSCAL_AR_SCHEMA_JSON)?;
    let bundle = build_multi_status_oscal_bundle()?;
    let valid_ar = mcj1::parse(&bundle.canonical_json)?;
    let valid_ap = mcj1::parse(&bundle.assessment_plan_canonical_json)?;

    // 1. Unexpected extra property at assessment-results root (additionalProperties: false).
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        ar.insert(
            "unexpected-extension".to_owned(),
            JsonValue::String("not-allowed".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "additional property",
            "extra property on assessment-results",
        )?;
    }

    // 2. Missing required metadata.oscal-version.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        meta.remove("oscal-version");
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "oscal-version",
            "missing metadata.oscal-version",
        )?;
    }

    // 3. Non-v4/v5 UUID rejected by OSCAL UUID pattern.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        ar.insert(
            "uuid".to_owned(),
            JsonValue::String("11111111-1111-1111-8111-111111111111".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "UUID v1 against OSCAL v4/v5 UUID pattern",
        )?;
    }

    // 4. Invalid RFC 3339 date-time (non-leap Feb 29) rejected.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        meta.insert(
            "last-modified".to_owned(),
            JsonValue::String("2026-02-29T10:00:00Z".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "non-leap Feb 29 timestamp against OSCAL date-time pattern",
        )?;
    }

    // 5. Invalid finding target.status.state enum value rejected.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let results = require_arr_mut(ar, "results")?;
        let Some(JsonValue::Object(res0)) = results.first_mut() else {
            return Err("expected result object".into());
        };
        let findings = require_arr_mut(res0, "findings")?;
        let Some(JsonValue::Object(finding0)) = findings.first_mut() else {
            return Err("expected finding object".into());
        };
        let target = require_obj_mut(finding0, "target")?;
        let status = require_obj_mut(target, "status")?;
        status.insert(
            "state".to_owned(),
            JsonValue::String("partially-satisfied".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "enum",
            "invalid target.status.state enum value",
        )?;
    }

    // 6. Empty `results` array rejected by minItems: 1.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        ar.insert("results".to_owned(), JsonValue::Array(Vec::new()));
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "minItems",
            "empty results array against minItems: 1",
        )?;
    }

    // 7. Invalid OSCAL token in prop.name (leading digit) rejected.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        let props = require_arr_mut(meta, "props")?;
        let Some(JsonValue::Object(prop0)) = props.first_mut() else {
            return Err("expected prop object".into());
        };
        prop0.insert(
            "name".to_owned(),
            JsonValue::String("0invalid-token".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "leading-digit prop.name against OSCAL token pattern",
        )?;
    }

    // 8. Invalid URI in prop.ns (missing scheme) rejected.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        let props = require_arr_mut(meta, "props")?;
        let Some(JsonValue::Object(prop0)) = props.first_mut() else {
            return Err("expected prop object".into());
        };
        prop0.insert(
            "ns".to_owned(),
            JsonValue::String("not-a-uri-without-scheme".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "schemeless prop.ns against OSCAL URI pattern",
        )?;
    }

    // 9. Companion assessment-plan: missing required `reviewed-controls` rejected.
    {
        let mut mutated = valid_ap.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ap = require_obj_mut(root, "assessment-plan")?;
        ap.remove("reviewed-controls");
        assert_schema_rejected(
            &ap_schema,
            &mutated,
            "reviewed-controls",
            "missing reviewed-controls on assessment-plan",
        )?;
    }

    // 10. Companion assessment-plan: unexpected extra property rejected.
    {
        let mut mutated = valid_ap.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ap = require_obj_mut(root, "assessment-plan")?;
        ap.insert(
            "bogus-field".to_owned(),
            JsonValue::String("nope".to_owned()),
        );
        assert_schema_rejected(
            &ap_schema,
            &mutated,
            "additional property",
            "extra property on assessment-plan",
        )?;
    }

    // 11. Companion assessment-plan: newline in metadata.title violates MarkupLineDatatype (^[^\n]+$)
    // and leading whitespace in metadata.version violates StringDatatype (^\S(.*\S)?$).
    {
        let mut mutated = valid_ap.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ap = require_obj_mut(root, "assessment-plan")?;
        let meta = require_obj_mut(ap, "metadata")?;
        meta.insert(
            "title".to_owned(),
            JsonValue::String("line1\nline2".to_owned()),
        );
        assert_schema_rejected(
            &ap_schema,
            &mutated,
            "pattern",
            "newline in metadata.title against MarkupLineDatatype pattern",
        )?;
    }
    {
        let mut mutated = valid_ap.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ap = require_obj_mut(root, "assessment-plan")?;
        let meta = require_obj_mut(ap, "metadata")?;
        meta.insert("version".to_owned(), JsonValue::String(" 1.0".to_owned()));
        assert_schema_rejected(
            &ap_schema,
            &mutated,
            "pattern",
            "leading whitespace in metadata.version against StringDatatype pattern",
        )?;
    }

    // 12. Finding related-observations enforces OSCAL 1.2.3 UUID pattern, required
    // `observation-uuid`, and additionalProperties: false.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let results = require_arr_mut(ar, "results")?;
        let Some(JsonValue::Object(res0)) = results.first_mut() else {
            return Err("expected result object".into());
        };
        let findings = require_arr_mut(res0, "findings")?;
        let Some(JsonValue::Object(finding0)) = findings.first_mut() else {
            return Err("expected finding object".into());
        };
        let rel_obs = require_arr_mut(finding0, "related-observations")?;
        let Some(JsonValue::Object(rel0)) = rel_obs.first_mut() else {
            return Err("expected related-observation object".into());
        };
        rel0.insert(
            "unexpected-field".to_owned(),
            JsonValue::String("disallowed".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "additional property",
            "extra property on OSCAL 1.2.3 finding.related-observations entry",
        )?;
    }
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let results = require_arr_mut(ar, "results")?;
        let Some(JsonValue::Object(res0)) = results.first_mut() else {
            return Err("expected result object".into());
        };
        let findings = require_arr_mut(res0, "findings")?;
        let Some(JsonValue::Object(finding0)) = findings.first_mut() else {
            return Err("expected finding object".into());
        };
        let rel_obs = require_arr_mut(finding0, "related-observations")?;
        let Some(JsonValue::Object(rel0)) = rel_obs.first_mut() else {
            return Err("expected related-observation object".into());
        };
        rel0.insert(
            "observation-uuid".to_owned(),
            JsonValue::String("11111111-1111-1111-8111-111111111111".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "UUID v1 on finding.related-observations[0].observation-uuid",
        )?;
    }
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let results = require_arr_mut(ar, "results")?;
        let Some(JsonValue::Object(res0)) = results.first_mut() else {
            return Err("expected result object".into());
        };
        let findings = require_arr_mut(res0, "findings")?;
        let Some(JsonValue::Object(finding0)) = findings.first_mut() else {
            return Err("expected finding object".into());
        };
        let rel_obs = require_arr_mut(finding0, "related-observations")?;
        let Some(JsonValue::Object(rel0)) = rel_obs.first_mut() else {
            return Err("expected related-observation object".into());
        };
        rel0.remove("observation-uuid");
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "missing required property `observation-uuid`",
            "missing observation-uuid on finding.related-observations[0]",
        )?;
    }

    // 13. Full-document RFC 3986 URI / URI-reference percent-encoding and OSCAL timestamp
    // leap-day pattern regressions plus valid relative-reference and Unicode line-terminator
    // controls.
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let import_ap = require_obj_mut(ar, "import-ap")?;
        import_ap.insert("href".to_owned(), JsonValue::String("%".to_owned()));
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "format `uri-reference`",
            "malformed percent encoding in import-ap.href",
        )?;
    }
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        let props = require_arr_mut(meta, "props")?;
        let Some(JsonValue::Object(prop0)) = props.first_mut() else {
            return Err("expected prop object".into());
        };
        prop0.insert(
            "ns".to_owned(),
            JsonValue::String("https://example.invalid/%GG".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "format `uri`",
            "malformed percent encoding in metadata.props[0].ns",
        )?;
    }
    {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        meta.insert(
            "last-modified".to_owned(),
            JsonValue::String("1904-02-29T00:00:00Z".to_owned()),
        );
        assert_schema_rejected(
            &ar_schema,
            &mutated,
            "pattern",
            "1904-02-29 against vendored OSCAL timestamp leap-day pattern",
        )?;
    }
    for valid_rel_ref in ["./plan.json", "#frag"] {
        let mut mutated = valid_ar.clone();
        let JsonValue::Object(root) = &mut mutated else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let import_ap = require_obj_mut(ar, "import-ap")?;
        import_ap.insert(
            "href".to_owned(),
            JsonValue::String(valid_rel_ref.to_owned()),
        );
        ar_schema.validate(&mutated).map_err(|err| {
            format!("valid relative reference `{valid_rel_ref}` must pass: {err}")
        })?;
    }
    for sep in ['\u{2028}', '\u{2029}'] {
        // `metadata.version` uses StringDatatype (^\S(.*\S)?$), where `.` excludes U+2028/U+2029.
        let mut rejected_doc = valid_ar.clone();
        let JsonValue::Object(root) = &mut rejected_doc else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        meta.insert("version".to_owned(), JsonValue::String(format!("1{sep}0")));
        assert_schema_rejected(
            &ar_schema,
            &rejected_doc,
            "pattern",
            "internal Unicode line terminator in metadata.version",
        )?;

        // Control: `metadata.title` uses MarkupLineDatatype (^[^\n]+$), which permits U+2028/U+2029.
        let mut accepted_doc = valid_ar.clone();
        let JsonValue::Object(root) = &mut accepted_doc else {
            return Err("expected object".into());
        };
        let ar = require_obj_mut(root, "assessment-results")?;
        let meta = require_obj_mut(ar, "metadata")?;
        meta.insert(
            "title".to_owned(),
            JsonValue::String(format!("Assessment{sep}Title")),
        );
        ar_schema.validate(&accepted_doc).map_err(|err| {
            format!(
                "control title with U+{:04X} must pass MarkupLineDatatype (^[^\\n]+$): {err}",
                u32::from(sep)
            )
        })?;
    }

    // 14. Validator fails closed on unsupported Draft-07 keywords, patterns, or external $refs.
    assert!(
        Draft07Schema::parse(r#"{"type":"object","not":{"type":"string"}}"#).is_err(),
        "unknown schema keyword `not` must fail closed"
    );
    assert!(
        Draft07Schema::parse(r#"{"type":"string","pattern":"^[a-z]+$"}"#).is_err(),
        "unrecognized pattern must fail closed"
    );
    assert!(
        Draft07Schema::parse(r#"{"$ref":"https://example.invalid/external.json"}"#).is_err(),
        "external $ref must fail closed"
    );

    Ok(())
}

#[test]
fn oscal_schema_predicates_match_pinned_patterns_and_rfc3986_boundaries() {
    // 1. Leap-year differential boundary table: vendored OSCAL regex vs RFC 3339 format.
    let datetime_cases: &[(&str, bool, bool)] = &[
        ("1904-02-29T00:00:00Z", false, true),
        ("2100-02-29T00:00:00Z", false, false),
        ("2000-02-29T00:00:00Z", true, true),
        ("2104-02-29T00:00:00Z", true, true),
        ("2400-02-29T00:00:00Z", true, true),
        ("2800-02-29T00:00:00Z", true, true),
        ("19-02-29T00:00:00Z", true, false),
    ];
    for &(input, expected_pattern, expected_rfc3339) in datetime_cases {
        assert_eq!(
            matches_oscal_pattern(PATTERN_DATETIME_WITH_TZ, input),
            expected_pattern,
            "PATTERN_DATETIME_WITH_TZ mismatch for `{input}`"
        );
        assert_eq!(
            is_rfc3339_datetime_format(input),
            expected_rfc3339,
            "RFC 3339 date-time format mismatch for `{input}`"
        );
    }

    // 2. OSCAL token Unicode General_Category=L / General_Category=N boundary table.
    let token_cases: &[(&str, bool)] = &[
        ("a\u{0345}", false), // Mn (Nonspacing_Mark, Alphabetic=Yes but not \p{L} or \p{N})
        ("\u{2160}x", false), // leading Nl (Roman numeral, not \p{L})
        ("a\u{2160}", true),  // non-leading Nl (\p{N} allowed after first char)
        ("_a", true),
        ("valid-token_1.0", true),
        ("0leading-digit", false),
    ];
    for &(input, expected) in token_cases {
        assert_eq!(
            matches_oscal_pattern(PATTERN_OSCAL_TOKEN, input),
            expected,
            "PATTERN_OSCAL_TOKEN mismatch for `{input:?}`"
        );
    }

    // 3. ECMAScript \S whitespace and `.` line-terminator boundary table.
    let bounded_cases: &[(&str, bool)] = &[
        ("\u{FEFF}abc", false),
        ("abc\u{FEFF}", false),
        ("\u{0085}abc", true),
        ("abc\u{0085}", true),
        ("a\u{2028}b", false),
        ("a\u{2029}b", false),
        ("a\nb", false),
        ("a\rb", false),
        ("a b", true),
    ];
    for &(input, expected) in bounded_cases {
        assert_eq!(
            matches_oscal_pattern(PATTERN_NON_WHITESPACE_BOUNDED, input),
            expected,
            "PATTERN_NON_WHITESPACE_BOUNDED mismatch for `{input:?}`"
        );
    }
    assert!(matches_oscal_pattern(PATTERN_NO_NEWLINE, "a\u{2028}b"));
    assert!(matches_oscal_pattern(PATTERN_NO_NEWLINE, "a\u{2029}b"));
    assert!(!matches_oscal_pattern(PATTERN_NO_NEWLINE, "a\nb"));

    // 4. Separate PATTERN_URI vs RFC 3986 URI and URI-reference grammar checks.
    //    (input, expected_pattern_uri, expected_rfc3986_uri, expected_rfc3986_uri_ref)
    let uri_cases: &[(&str, bool, bool, bool)] = &[
        ("a:b", false, true, true),
        ("https://example.invalid/a%20b?x=1#y", true, true, true),
        ("https://example.invalid/%GG", true, false, false),
        ("https://example.invalid/%0", true, false, false),
        ("%", false, false, false),
        ("./plan.json", false, false, true),
        ("#frag", false, false, true),
        ("http://[2001:db8::1]:8080/p?q=1#f", true, true, true),
        ("http://[::ffff:192.0.2.128]/p", true, true, true),
        ("http://[v1.fe80::a+en1]/p", true, true, true),
        ("http://[::g]/p", true, false, false),
        ("http://example.invalid:abc/p", true, false, false),
        ("urn:example:animal:ferret:nose", true, true, true),
        ("https://example.invalid/a\u{2028}b", false, false, false),
    ];
    for &(input, exp_pat, exp_uri, exp_ref) in uri_cases {
        assert_eq!(
            matches_oscal_pattern(PATTERN_URI, input),
            exp_pat,
            "PATTERN_URI mismatch for `{input:?}`"
        );
        assert_eq!(
            is_rfc3986_uri(input),
            exp_uri,
            "RFC 3986 URI mismatch for `{input:?}`"
        );
        assert_eq!(
            is_rfc3986_uri_reference(input),
            exp_ref,
            "RFC 3986 URI-reference mismatch for `{input:?}`"
        );
    }
}

fn export_single_check_with_timestamps(
    collected_at_rfc3339: &str,
    generated_at_rfc3339: &str,
    now_epoch_seconds: u64,
) -> Result<OscalExportBundle, PolicyError> {
    let tenant_id = TenantId::parse("33333333-3333-4333-8333-333333333333")
        .map_err(|err| PolicyError::InvalidDocument(err.to_string()))?;
    let reviewer = PrincipalId::parse("legal-reviewer")
        .map_err(|err| PolicyError::InvalidDocument(err.to_string()))?;
    let verifier = TestRightsVerifier {
        expected_reviewer: reviewer.clone(),
    };
    let controls = [PackControlContent {
        control_id: "HDS-2.0-ENC-01",
        verbatim_third_party_prose: None,
    }];
    let manifest_digest =
        compute_pack_control_manifest_digest("hds-referentiel", "2.0", &controls)?;
    let mut record = DistributionRightsRecord {
        record_id: "rights-hds-oscal-boundary".to_owned(),
        tenant_id: None,
        pack_id: "hds-referentiel".to_owned(),
        framework_version: "2.0".to_owned(),
        distribution_mode: DistributionMode::BuiltInReferenceMapping,
        license_basis: "ID-only technical reference mapping".to_owned(),
        reviewed_by: reviewer,
        issued_at_epoch_seconds: now_epoch_seconds.saturating_sub(86_400),
        expires_at_epoch_seconds: Some(now_epoch_seconds.saturating_add(86_400)),
        third_party_prose_redistributable: false,
        control_manifest_digest: manifest_digest,
        signature_bytes: Vec::new(),
    };
    let payload_digest = record.canonical_payload_digest()?;
    record.signature_bytes = compute_test_signature(&payload_digest)?;
    let admitted = admit_compliance_pack_with_revocation(
        "hds-referentiel",
        Some(&record),
        &verifier,
        &NoRevocations,
        now_epoch_seconds,
        &controls,
    )?;
    let check = ComplianceCheckInput {
        record_id: "rec-boundary-ts".to_owned(),
        tenant_id: tenant_id.clone(),
        asset_id: "node-boundary-01".to_owned(),
        policy_revision_digest: try_sha256(b"rev-boundary-ts").map_err(PolicyError::Digest)?,
        pack_id: "hds-referentiel".to_owned(),
        pack_version: "2.0".to_owned(),
        check_id: "CHK.BOUNDARY.01".to_owned(),
        collected_at_rfc3339: collected_at_rfc3339.to_owned(),
        signer: "agent-boundary-01".to_owned(),
        signature_algorithm: "ml-dsa-65".to_owned(),
        status: ComplianceCheckStatus::Pass,
        mappings: vec![ControlMapping {
            framework: "HDS".to_owned(),
            framework_version: "2.0".to_owned(),
            control_id: "HDS-2.0-ENC-01".to_owned(),
            mapping_version: "1.0".to_owned(),
        }],
    };
    export_oscal_1_2_assessment_results(
        EXPORT_UUID_SINGLE,
        tenant_id,
        generated_at_rfc3339,
        now_epoch_seconds,
        &[check],
        &[admitted],
        &NoRevocations,
    )
}

#[test]
fn oscal_1_2_export_enforces_released_schema_timestamp_calendar_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    // 3000-01-01T05:33:20Z: keeps all 1970..=3000 test timestamps within clock skew and pack validity.
    const BOUNDARY_NOW_EPOCH: u64 = 32_503_700_000;

    let ap_schema = Draft07Schema::parse(OSCAL_AP_SCHEMA_JSON)?;
    let ar_schema = Draft07Schema::parse(OSCAL_AR_SCHEMA_JSON)?;

    // 1. Rejected `collected_at_rfc3339` values (direct and UTC-offset-crossing).
    let rejected_collected = [
        ("1972-02-29T10:00:00Z", "1972-03-01T10:00:00Z"),
        ("1996-02-29T23:59:59Z", "1996-03-01T00:00:00Z"),
        ("1972-02-28T23:30:00-01:00", "1972-03-01T10:00:00Z"),
        ("3000-01-01T00:00:00Z", "2999-12-31T23:59:59Z"),
        ("2999-12-31T23:30:00-01:00", "2999-12-31T23:59:59Z"),
    ];
    for (collected, generated) in rejected_collected {
        let err = export_single_check_with_timestamps(collected, generated, BOUNDARY_NOW_EPOCH)
            .err()
            .ok_or_else(|| {
                format!(
                    "expected collected_at_rfc3339 `{collected}` to be rejected by OSCAL 1.2.3 calendar boundary"
                )
            })?;
        assert!(
            matches!(
                err,
                PolicyError::InvalidIdentifier {
                    field: "collected_at_rfc3339",
                    ..
                }
            ),
            "expected InvalidIdentifier(collected_at_rfc3339) for `{collected}`, got {err:?}"
        );
    }

    // 2. Rejected `generated_at_rfc3339` values (direct and UTC-offset-crossing).
    let rejected_generated = [
        ("1972-02-28T10:00:00Z", "1972-02-29T10:00:00Z"),
        ("1972-02-28T10:00:00Z", "1972-02-28T23:30:00-01:00"),
        ("2999-12-31T23:59:58Z", "3000-01-01T00:00:00Z"),
        ("2999-12-31T23:59:58Z", "2999-12-31T23:30:00-01:00"),
    ];
    for (collected, generated) in rejected_generated {
        let err = export_single_check_with_timestamps(collected, generated, BOUNDARY_NOW_EPOCH)
            .err()
            .ok_or_else(|| {
                format!(
                    "expected generated_at_rfc3339 `{generated}` to be rejected by OSCAL 1.2.3 calendar boundary"
                )
            })?;
        assert!(
            matches!(
                err,
                PolicyError::InvalidIdentifier {
                    field: "generated_at_rfc3339",
                    ..
                }
            ),
            "expected InvalidIdentifier(generated_at_rfc3339) for `{generated}`, got {err:?}"
        );
    }

    // 3. Accepted boundary and UTC-offset-crossing timestamps produce schema-valid exports.
    let accepted_pairs = [
        (
            "1972-02-28T10:00:00Z",
            "1972-02-28T10:05:00Z",
            "1972-02-28T10:00:00Z",
            "1972-02-28T10:05:00Z",
        ),
        (
            "1972-03-29T10:00:00Z",
            "1972-03-29T10:05:00Z",
            "1972-03-29T10:00:00Z",
            "1972-03-29T10:05:00Z",
        ),
        (
            "1972-02-29T23:30:00-01:00",
            "1972-02-29T23:45:00-01:00",
            "1972-03-01T00:30:00Z",
            "1972-03-01T00:45:00Z",
        ),
        (
            "2000-02-29T10:00:00Z",
            "2000-02-29T10:05:00Z",
            "2000-02-29T10:00:00Z",
            "2000-02-29T10:05:00Z",
        ),
        (
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:05:00Z",
            "2024-02-29T10:00:00Z",
            "2024-02-29T10:05:00Z",
        ),
        (
            "2999-12-31T23:59:58Z",
            "2999-12-31T23:59:59Z",
            "2999-12-31T23:59:58Z",
            "2999-12-31T23:59:59Z",
        ),
        (
            "3000-01-01T00:15:00+01:00",
            "3000-01-01T00:30:00+01:00",
            "2999-12-31T23:15:00Z",
            "2999-12-31T23:30:00Z",
        ),
    ];
    for (collected, generated, expected_collected_utc, expected_generated_utc) in accepted_pairs {
        let bundle = export_single_check_with_timestamps(collected, generated, BOUNDARY_NOW_EPOCH)?;
        let ar_doc = mcj1::parse(&bundle.canonical_json)?;
        let ap_doc = mcj1::parse(&bundle.assessment_plan_canonical_json)?;
        ar_schema.validate(&ar_doc).map_err(|err| {
            format!(
                "assessment-results for ({collected}, {generated}) failed OSCAL 1.2.3 schema validation: {err}"
            )
        })?;
        ap_schema.validate(&ap_doc).map_err(|err| {
            format!(
                "assessment-plan for ({collected}, {generated}) failed OSCAL 1.2.3 schema validation: {err}"
            )
        })?;

        let JsonValue::Object(ar_root) = &ar_doc else {
            return Err("expected assessment-results root object".into());
        };
        let ar = require_obj(ar_root, "assessment-results")?;
        let meta = require_obj(ar, "metadata")?;
        assert_eq!(
            require_str(meta, "last-modified")?,
            expected_generated_utc,
            "unexpected canonical metadata.last-modified for `{generated}`"
        );
        let results = require_arr(ar, "results")?;
        let Some(JsonValue::Object(res0)) = results.first() else {
            return Err("expected result object".into());
        };
        assert_eq!(
            require_str(res0, "start")?,
            expected_generated_utc,
            "unexpected canonical results[0].start for `{generated}`"
        );
        let observations = require_arr(res0, "observations")?;
        let Some(JsonValue::Object(obs0)) = observations.first() else {
            return Err("expected observation object".into());
        };
        assert_eq!(
            require_str(obs0, "collected")?,
            expected_collected_utc,
            "unexpected canonical observations[0].collected for `{collected}`"
        );
    }

    Ok(())
}
