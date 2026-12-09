//! Bounded generative property tests for Evidence 0.2 schema admission, legacy 0.1 adaptation,
//! execution-authority exclusion, and OCSF projection.
//!
//! Uses a dependency-free deterministic PRNG (`SplitMix64`) controllable via
//! `MUNIO_FUZZ_ITERATIONS` and `MUNIO_FUZZ_SEED`.

use std::collections::BTreeMap;

use munio_contracts::mcj1::{self, JsonValue};
use munio_evidence::base64::{decode_standard, encode_standard};
use munio_evidence::ocsf::project_to_ocsf;
use munio_evidence::verifier::{
    AuthorityOrigin, AuthoritySource, DispatchBranch, EvidenceError, EvidenceSignatureVerifier,
    LegacyImportContext, SignatureContext, SignatureEnvelope, adapt_legacy_01_to_02,
    legacy_signing_payload, reject_execution_authority_from_evidence,
    validate_evidence_schema_bytes, verify_evidence_authenticated,
};
use munio_test_support::{DeterministicRng, PropRunConfig};

const DEFAULT_SEED: u64 = 0x4556_4944_454e_4345;

fn load_config(target: &str, domain_salt: u64) -> Result<PropRunConfig, String> {
    let config = PropRunConfig::from_env(DEFAULT_SEED, domain_salt)
        .map_err(|err| format!("{target}: {err}"))?;
    config.announce(target);
    Ok(config)
}

struct RejectAllVerifier;

impl EvidenceSignatureVerifier for RejectAllVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        _signing_payload: &[u8],
        _signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        Err(EvidenceError::SignatureVerificationFailed { context })
    }
}

fn gen_token(rng: &mut DeterministicRng, max_len: usize) -> String {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789-_.:";
    let len = 1 + rng.next_usize(max_len.max(1));
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        out.push(char::from(alphabet[rng.next_usize(alphabet.len())]));
    }
    out
}

fn gen_hex_digest(rng: &mut DeterministicRng) -> String {
    let mut out = String::from("sha256:");
    let hex = b"0123456789abcdef";
    for _ in 0..64 {
        out.push(char::from(hex[rng.next_usize(16)]));
    }
    out
}

fn format_noncanonical_object(
    obj: &BTreeMap<String, JsonValue>,
    rng: &mut DeterministicRng,
) -> Result<Vec<u8>, String> {
    let entries: Vec<(&String, &JsonValue)> = obj.iter().rev().collect();
    let indent = if rng.next_bool() { "  " } else { "\t" };
    let mut out = String::from("{\n");
    for (idx, (key, value)) in entries.iter().enumerate() {
        let key_json = JsonValue::String((*key).clone())
            .to_canonical_string()
            .map_err(|err| format!("failed to encode legacy key {key:?}: {err}"))?;
        let val_json = value
            .to_canonical_string()
            .map_err(|err| format!("failed to encode legacy value for {key:?}: {err}"))?;
        out.push_str(indent);
        out.push_str(&key_json);
        out.push_str(" : ");
        out.push_str(&val_json);
        if idx + 1 < entries.len() {
            out.push_str(" ,\n");
        } else {
            out.push('\n');
        }
    }
    out.push_str("}\n");
    Ok(out.into_bytes())
}

fn gen_valid_legacy_01(
    rng: &mut DeterministicRng,
) -> Result<(Vec<u8>, BTreeMap<String, String>), String> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(gen_token(rng, 24)),
    );

    let mut asset = BTreeMap::new();
    asset.insert("asset_id".to_owned(), JsonValue::String(gen_token(rng, 24)));
    let alias_count = rng.next_usize(4);
    let mut aliases = Vec::with_capacity(alias_count);
    for _ in 0..alias_count {
        let mut alias = BTreeMap::new();
        alias.insert(
            "namespace".to_owned(),
            JsonValue::String(gen_token(rng, 12)),
        );
        alias.insert("value".to_owned(), JsonValue::String(gen_token(rng, 16)));
        aliases.push(JsonValue::Object(alias));
    }
    asset.insert("aliases".to_owned(), JsonValue::Array(aliases));
    obj.insert("asset".to_owned(), JsonValue::Object(asset));

    obj.insert(
        "policy_revision_digest".to_owned(),
        JsonValue::String(gen_hex_digest(rng)),
    );

    let mut check = BTreeMap::new();
    check.insert("check_id".to_owned(), JsonValue::String(gen_token(rng, 20)));
    check.insert("pack_id".to_owned(), JsonValue::String(gen_token(rng, 20)));
    check.insert(
        "pack_version".to_owned(),
        JsonValue::String(gen_token(rng, 12)),
    );
    obj.insert("check".to_owned(), JsonValue::Object(check));

    obj.insert("mappings".to_owned(), JsonValue::Array(Vec::new()));

    let mut obs = BTreeMap::new();
    obs.insert("method".to_owned(), JsonValue::String(gen_token(rng, 16)));
    obs.insert(
        "collected_at".to_owned(),
        JsonValue::String("2026-12-01T12:34:56Z".to_owned()),
    );
    obs.insert("value".to_owned(), JsonValue::String(gen_token(rng, 32)));
    obj.insert("observation".to_owned(), JsonValue::Object(obs));

    let mut res = BTreeMap::new();
    res.insert("ocsf_class_uid".to_owned(), JsonValue::Int(2003));
    res.insert(
        "status_id".to_owned(),
        JsonValue::Int(1 + i64::try_from(rng.next_usize(3)).unwrap_or(0)),
    );
    obj.insert("result".to_owned(), JsonValue::Object(res));

    let mut sig = BTreeMap::new();
    sig.insert("signer".to_owned(), JsonValue::String(gen_token(rng, 16)));
    sig.insert(
        "algorithm".to_owned(),
        JsonValue::String("ed25519".to_owned()),
    );
    sig.insert("digest".to_owned(), JsonValue::String(gen_hex_digest(rng)));
    obj.insert("signature".to_owned(), JsonValue::Object(sig));

    let mut expected_extras = BTreeMap::new();
    let extra_count = rng.next_usize(4);
    for idx in 0..extra_count {
        let key = format!("x_extra_{idx}_{}", gen_token(rng, 8));
        let val = gen_token(rng, 64);
        obj.insert(key.clone(), JsonValue::String(val.clone()));
        expected_extras.insert(key, val);
    }

    // Emit noncanonical whitespace and reversed top-level member order so byte-for-byte
    // preservation checks distinguish exact raw preservation from semantic equivalence.
    let raw = format_noncanonical_object(&obj, rng)?;
    Ok((raw, expected_extras))
}

fn gen_valid_native_02(rng: &mut DeterministicRng) -> Vec<u8> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "schema_version".to_owned(),
        JsonValue::String("0.2".to_owned()),
    );
    obj.insert(
        "record_id".to_owned(),
        JsonValue::String(format!("rec-{}", gen_token(rng, 24))),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(gen_token(rng, 20)),
    );

    let mut auth = BTreeMap::new();
    auth.insert("source".to_owned(), JsonValue::String("server".to_owned()));
    auth.insert(
        "executed_via".to_owned(),
        JsonValue::String("server-agent".to_owned()),
    );
    auth.insert("origin".to_owned(), JsonValue::String("native".to_owned()));
    auth.insert("import_ref".to_owned(), JsonValue::Null);
    obj.insert("authority".to_owned(), JsonValue::Object(auth));

    obj.insert(
        "critical_extensions".to_owned(),
        JsonValue::Array(Vec::new()),
    );

    let mut sig = BTreeMap::new();
    sig.insert(
        "signer".to_owned(),
        JsonValue::String("agent-01".to_owned()),
    );
    sig.insert(
        "algorithm".to_owned(),
        JsonValue::String("ml-dsa-65".to_owned()),
    );
    sig.insert("digest".to_owned(), JsonValue::String(gen_hex_digest(rng)));
    obj.insert("signature".to_owned(), JsonValue::Object(sig));

    let mut subj = BTreeMap::new();
    subj.insert("kind".to_owned(), JsonValue::String("device".to_owned()));
    subj.insert("id".to_owned(), JsonValue::String(gen_token(rng, 16)));
    obj.insert("subject".to_owned(), JsonValue::Object(subj));

    obj.insert(
        "profile".to_owned(),
        JsonValue::String("inventory-observation".to_owned()),
    );

    let mut obs = BTreeMap::new();
    obs.insert("method".to_owned(), JsonValue::String("agent".to_owned()));
    obs.insert(
        "collected_at".to_owned(),
        JsonValue::String("2026-12-01T00:00:00Z".to_owned()),
    );
    obj.insert("observation".to_owned(), JsonValue::Object(obs));

    obj.insert(
        "inventory_schema_version".to_owned(),
        JsonValue::String("0.2".to_owned()),
    );
    obj.insert(
        "snapshot_digest".to_owned(),
        JsonValue::String(gen_hex_digest(rng)),
    );

    let mut res = BTreeMap::new();
    res.insert(
        "status".to_owned(),
        JsonValue::String("collected".to_owned()),
    );
    obj.insert("result".to_owned(), JsonValue::Object(res));

    JsonValue::Object(obj)
        .to_canonical_string()
        .unwrap_or_default()
        .into_bytes()
}

fn default_import_ctx() -> LegacyImportContext {
    LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-receipt-001".to_owned(),
        imported_at: "2026-12-01T13:00:00Z".to_owned(),
        importer: "munio-importer".to_owned(),
        import_signer: "importer-key-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            .to_owned(),
        import_signature_value: None,
    }
}

#[test]
fn evidence_legacy_adaptation_preserves_schema_and_execution_exclusion() -> Result<(), String> {
    let config = load_config(
        "evidence_legacy_adaptation_preserves_schema_and_execution_exclusion",
        0x11,
    )?;
    let mut rng = config.rng();
    let ctx = default_import_ctx();

    for iter in 0..config.iterations {
        let (raw_legacy, expected_extras) = gen_valid_legacy_01(&mut rng)?;

        // Valid legacy 0.1 must validate as Legacy01 and be rejected at execution boundary.
        let validated = validate_evidence_schema_bytes(&raw_legacy)
            .map_err(|err| format!("iter={iter}: valid legacy 0.1 rejected: {err}"))?;
        assert_eq!(validated.branch(), DispatchBranch::Legacy01);
        assert_eq!(
            reject_execution_authority_from_evidence(&raw_legacy),
            Err(EvidenceError::ImportedExecutionAuthorityForbidden)
        );

        let proj_legacy = project_to_ocsf(&validated);
        assert!(proj_legacy.to_json_object().to_canonical_string().is_ok());

        // Legacy signing payload must parse cleanly, be byte-deterministic, equal the MCJ-1
        // canonical bytes of the object without `signature`, and re-parse without `signature`.
        let text = std::str::from_utf8(&raw_legacy)
            .map_err(|err| format!("iter={iter}: generated legacy payload is not UTF-8: {err}"))?;
        let parsed = mcj1::parse(text)
            .map_err(|err| format!("iter={iter}: generated legacy payload failed parse: {err}"))?;
        let canonical_full = parsed
            .to_canonical_string()
            .map_err(|err| format!("iter={iter}: canonicalization failed: {err}"))?;
        assert_ne!(
            raw_legacy.as_slice(),
            canonical_full.as_bytes(),
            "iter={iter}: generated legacy input must carry noncanonical formatting"
        );

        let sig_payload_first = legacy_signing_payload(&parsed).map_err(|err| {
            format!("iter={iter}: legacy_signing_payload first call failed: {err}")
        })?;
        let sig_payload_second = legacy_signing_payload(&parsed).map_err(|err| {
            format!("iter={iter}: legacy_signing_payload second call failed: {err}")
        })?;
        assert_eq!(
            sig_payload_first, sig_payload_second,
            "iter={iter}: legacy_signing_payload must be byte-deterministic"
        );
        let JsonValue::Object(mut without_signature) = parsed else {
            return Err(format!(
                "iter={iter}: parsed legacy record is not an object"
            ));
        };
        assert!(
            without_signature.remove("signature").is_some(),
            "iter={iter}: generated legacy record must contain a signature member"
        );
        let expected_sig_payload = JsonValue::Object(without_signature)
            .to_canonical_string()
            .map_err(|err| format!("iter={iter}: expected signing payload failed: {err}"))?;
        assert_eq!(
            sig_payload_first.as_slice(),
            expected_sig_payload.as_bytes(),
            "iter={iter}: legacy_signing_payload must match MCJ-1 canonical bytes without signature"
        );
        let sig_payload_text = std::str::from_utf8(&sig_payload_first).map_err(|err| {
            format!("iter={iter}: legacy_signing_payload output is not UTF-8: {err}")
        })?;
        let JsonValue::Object(reparsed_sig_payload) = mcj1::parse(sig_payload_text)
            .map_err(|err| format!("iter={iter}: legacy_signing_payload failed re-parse: {err}"))?
        else {
            return Err(format!(
                "iter={iter}: re-parsed legacy signing payload is not an object"
            ));
        };
        assert!(
            !reparsed_sig_payload.contains_key("signature"),
            "iter={iter}: legacy_signing_payload must exclude signature member"
        );

        // Adaptation to 0.2 must succeed, preserve exact raw noncanonical legacy bytes and
        // unmapped `x_extra_*` extension members, pass 0.2 schema validation as Imported, and
        // fail execution-authority exclusion fail-closed.
        let adapted = adapt_legacy_01_to_02(&raw_legacy, &ctx, None)
            .map_err(|err| format!("iter={iter}: adapt_legacy_01_to_02 failed: {err}"))?;
        let JsonValue::Object(ref adapted_obj) = adapted else {
            return Err(format!("iter={iter}: adapted record is not an object"));
        };
        let Some(JsonValue::Object(legacy_source)) = adapted_obj.get("legacy_source") else {
            return Err(format!(
                "iter={iter}: adapted record missing legacy_source object"
            ));
        };
        let Some(JsonValue::String(original_b64)) = legacy_source.get("original_bytes_b64") else {
            return Err(format!(
                "iter={iter}: legacy_source missing original_bytes_b64 string"
            ));
        };
        let decoded_original = decode_standard(original_b64)
            .map_err(|err| format!("iter={iter}: failed to decode original_bytes_b64: {err}"))?;
        assert_eq!(
            decoded_original, raw_legacy,
            "iter={iter}: decoded original_bytes_b64 must match exact noncanonical input bytes"
        );
        let decoded_text = std::str::from_utf8(&decoded_original)
            .map_err(|err| format!("iter={iter}: decoded original bytes are not UTF-8: {err}"))?;
        let JsonValue::Object(decoded_obj) = mcj1::parse(decoded_text)
            .map_err(|err| format!("iter={iter}: decoded original bytes failed parse: {err}"))?
        else {
            return Err(format!(
                "iter={iter}: decoded original bytes are not an object"
            ));
        };
        for (extra_key, extra_val) in &expected_extras {
            assert_eq!(
                decoded_obj.get(extra_key),
                Some(&JsonValue::String(extra_val.clone())),
                "iter={iter}: decoded original legacy object must preserve {extra_key}"
            );
        }
        let Some(JsonValue::Array(unmapped_arr)) = legacy_source.get("unmapped_fields") else {
            return Err(format!(
                "iter={iter}: legacy_source missing unmapped_fields array"
            ));
        };
        let mut unmapped_names = Vec::with_capacity(unmapped_arr.len());
        for entry in unmapped_arr {
            let JsonValue::String(name) = entry else {
                return Err(format!(
                    "iter={iter}: legacy_source.unmapped_fields contains non-string element"
                ));
            };
            unmapped_names.push(name.clone());
        }
        unmapped_names.sort();
        let expected_extra_keys: Vec<String> = expected_extras.keys().cloned().collect();
        assert_eq!(
            unmapped_names, expected_extra_keys,
            "iter={iter}: legacy_source.unmapped_fields must match generated x_extra_* keys"
        );

        let adapted_bytes = adapted
            .to_canonical_string()
            .map_err(|err| format!("iter={iter}: adapted canonical string failed: {err}"))?
            .into_bytes();
        let validated_02 = validate_evidence_schema_bytes(&adapted_bytes)
            .map_err(|err| format!("iter={iter}: adapted 0.2 rejected: {err}"))?;
        assert_eq!(validated_02.branch(), DispatchBranch::Current02);
        assert_eq!(validated_02.origin(), AuthorityOrigin::Imported);
        assert_eq!(
            validated_02.record_id(),
            validated.record_id(),
            "iter={iter}: deterministic legacy record_id must be preserved across adaptation"
        );
        assert_eq!(
            reject_execution_authority_from_evidence(&adapted_bytes),
            Err(EvidenceError::ImportedExecutionAuthorityForbidden)
        );
        let proj_02 = project_to_ocsf(&validated_02);
        assert!(proj_02.to_json_object().to_canonical_string().is_ok());
    }
    Ok(())
}

#[test]
fn evidence_arbitrary_and_mutated_inputs_never_panic() -> Result<(), String> {
    let config = load_config("evidence_arbitrary_and_mutated_inputs_never_panic", 0x12)?;
    let mut rng = config.rng();
    let ctx = default_import_ctx();
    let verifier = RejectAllVerifier;

    for iter in 0..config.iterations {
        let mut bytes = match iter % 4 {
            0 => {
                let len = rng.next_usize(512);
                let mut buf = Vec::with_capacity(len);
                for _ in 0..len {
                    buf.push(rng.next_u8());
                }
                buf
            }
            1 => gen_valid_native_02(&mut rng),
            2 => gen_valid_legacy_01(&mut rng)?.0,
            _ => {
                let raw = gen_valid_legacy_01(&mut rng)?.0;
                adapt_legacy_01_to_02(&raw, &ctx, None)
                    .and_then(|v| v.to_canonical_string().map_err(EvidenceError::InvalidJson))
                    .map(String::into_bytes)
                    .unwrap_or(raw)
            }
        };

        if iter % 4 != 0 && !bytes.is_empty() && rng.next_bool() {
            let mutations = 1 + rng.next_usize(6);
            for _ in 0..mutations {
                let pos = rng.next_usize(bytes.len());
                bytes[pos] = rng.next_u8();
            }
        }

        if let Ok(validated) = validate_evidence_schema_bytes(&bytes) {
            let projection = project_to_ocsf(&validated);
            assert!(projection.to_json_object().to_canonical_string().is_ok());
            if validated.origin() == AuthorityOrigin::Imported
                || validated.branch() == DispatchBranch::Legacy01
            {
                assert_eq!(
                    reject_execution_authority_from_evidence(&bytes),
                    Err(EvidenceError::ImportedExecutionAuthorityForbidden)
                );
            }
        }
        let _ = reject_execution_authority_from_evidence(&bytes);
        let _ = adapt_legacy_01_to_02(&bytes, &ctx, None);
        assert!(verify_evidence_authenticated(&bytes, &verifier).is_err());

        // Exercise base64 codec on long arbitrary byte buffers too.
        let b64_len = rng.next_usize(384);
        let mut raw_b64 = Vec::with_capacity(b64_len);
        for _ in 0..b64_len {
            raw_b64.push(rng.next_u8());
        }
        let encoded = encode_standard(&raw_b64);
        let decoded = decode_standard(&encoded);
        assert_eq!(decoded.as_deref(), Ok(raw_b64.as_slice()));
        let _ = decode_standard(&String::from_utf8_lossy(&bytes));
    }
    Ok(())
}
