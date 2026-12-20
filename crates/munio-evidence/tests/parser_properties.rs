//! Bounded generative property tests for canonical Evidence 0.2 schema admission, outer signing
//! payloads, execution-authority exclusion, and OCSF projection.
//!
//! Uses a dependency-free deterministic PRNG (`SplitMix64`) controllable via
//! `MUNIO_FUZZ_ITERATIONS` and `MUNIO_FUZZ_SEED`.

use std::collections::BTreeMap;

use munio_contracts::mcj1::{self, JsonValue};
use munio_evidence::base64::{decode_standard, encode_standard};
use munio_evidence::ocsf::project_to_ocsf;
use munio_evidence::verifier::{
    AuthorityOrigin, DOMAIN_EVIDENCE_OUTER_SIGNING_V1, EvidenceError, EvidenceSignatureVerifier,
    SignatureContext, SignatureEnvelope, evidence_outer_signing_payload,
    reject_execution_authority_from_evidence, validate_evidence_schema_bytes,
    verify_evidence_authenticated,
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
            .map_err(|err| format!("failed to encode key {key:?}: {err}"))?;
        let val_json = value
            .to_canonical_string()
            .map_err(|err| format!("failed to encode value for {key:?}: {err}"))?;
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

fn gen_valid_native_02_map(rng: &mut DeterministicRng) -> BTreeMap<String, JsonValue> {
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
    obj
}

fn gen_valid_native_02(rng: &mut DeterministicRng) -> Vec<u8> {
    JsonValue::Object(gen_valid_native_02_map(rng))
        .to_canonical_string()
        .unwrap_or_default()
        .into_bytes()
}

fn gen_valid_imported_02(rng: &mut DeterministicRng) -> Result<Vec<u8>, String> {
    let mut obj = gen_valid_native_02_map(rng);
    let mut auth = BTreeMap::new();
    auth.insert("source".to_owned(), JsonValue::String("server".to_owned()));
    auth.insert(
        "executed_via".to_owned(),
        JsonValue::String("server-connector".to_owned()),
    );
    auth.insert(
        "origin".to_owned(),
        JsonValue::String("imported".to_owned()),
    );
    auth.insert(
        "import_ref".to_owned(),
        JsonValue::String(format!("imp-{}", gen_token(rng, 16))),
    );
    obj.insert("authority".to_owned(), JsonValue::Object(auth));

    let mut prov = BTreeMap::new();
    prov.insert(
        "imported_at".to_owned(),
        JsonValue::String("2026-12-01T13:00:00Z".to_owned()),
    );
    prov.insert(
        "importer".to_owned(),
        JsonValue::String("munio-importer".to_owned()),
    );
    prov.insert(
        "source_contract_version".to_owned(),
        JsonValue::String("0.2".to_owned()),
    );
    prov.insert(
        "original_signature_check".to_owned(),
        JsonValue::String("unverifiable".to_owned()),
    );
    obj.insert("import_provenance".to_owned(), JsonValue::Object(prov));

    format_noncanonical_object(&obj, rng)
}

#[test]
fn canonical_evidence_02_signing_payload_and_execution_exclusion() -> Result<(), String> {
    let config = load_config(
        "canonical_evidence_02_signing_payload_and_execution_exclusion",
        0x11,
    )?;
    let mut rng = config.rng();

    for iter in 0..config.iterations {
        let raw_imported = gen_valid_imported_02(&mut rng)?;
        let validated = validate_evidence_schema_bytes(&raw_imported)
            .map_err(|err| format!("iter={iter}: valid imported 0.2 rejected: {err}"))?;
        assert_eq!(validated.origin(), AuthorityOrigin::Imported);
        assert_eq!(
            reject_execution_authority_from_evidence(&raw_imported),
            Err(EvidenceError::ImportedExecutionAuthorityForbidden)
        );
        let proj = project_to_ocsf(&validated);
        assert!(proj.to_json_object().to_canonical_string().is_ok());

        // Outer signing payload must be deterministic, domain-separated, and bind `signature` to
        // `{"algorithm": ..., "signer": ...}` only.
        let text = std::str::from_utf8(&raw_imported)
            .map_err(|err| format!("iter={iter}: generated payload is not UTF-8: {err}"))?;
        let parsed = mcj1::parse(text)
            .map_err(|err| format!("iter={iter}: generated payload failed parse: {err}"))?;
        let payload_first = evidence_outer_signing_payload(&parsed).map_err(|err| {
            format!("iter={iter}: outer signing payload first call failed: {err}")
        })?;
        let payload_second = evidence_outer_signing_payload(&parsed).map_err(|err| {
            format!("iter={iter}: outer signing payload second call failed: {err}")
        })?;
        assert_eq!(payload_first, payload_second);

        let JsonValue::Object(mut bound) = parsed else {
            return Err(format!("iter={iter}: parsed record is not an object"));
        };
        let Some(JsonValue::Object(sig_obj)) = bound.get("signature") else {
            return Err(format!("iter={iter}: missing signature object"));
        };
        let Some(JsonValue::String(algorithm)) = sig_obj.get("algorithm") else {
            return Err(format!("iter={iter}: missing signature.algorithm"));
        };
        let Some(JsonValue::String(signer)) = sig_obj.get("signer") else {
            return Err(format!("iter={iter}: missing signature.signer"));
        };
        let mut sig_binding = BTreeMap::new();
        sig_binding.insert("algorithm".to_owned(), JsonValue::String(algorithm.clone()));
        sig_binding.insert("signer".to_owned(), JsonValue::String(signer.clone()));
        bound.insert("signature".to_owned(), JsonValue::Object(sig_binding));
        let expected_canonical = JsonValue::Object(bound)
            .to_canonical_string()
            .map_err(|err| format!("iter={iter}: expected signing payload failed: {err}"))?;
        let mut expected_payload =
            Vec::with_capacity(DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len() + expected_canonical.len());
        expected_payload.extend_from_slice(DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
        expected_payload.extend_from_slice(expected_canonical.as_bytes());
        assert_eq!(payload_first, expected_payload);

        // Removing `schema_version` must always fail closed as UnsupportedVersion.
        let mut unversioned_map = gen_valid_native_02_map(&mut rng);
        unversioned_map.remove("schema_version");
        let unversioned_bytes = JsonValue::Object(unversioned_map)
            .to_canonical_string()
            .map_err(|err| format!("iter={iter}: unversioned canonicalization failed: {err}"))?
            .into_bytes();
        assert_eq!(
            validate_evidence_schema_bytes(&unversioned_bytes),
            Err(EvidenceError::UnsupportedVersion { found: None })
        );
    }
    Ok(())
}

#[test]
fn evidence_arbitrary_and_mutated_inputs_never_panic() -> Result<(), String> {
    let config = load_config("evidence_arbitrary_and_mutated_inputs_never_panic", 0x12)?;
    let mut rng = config.rng();
    let verifier = RejectAllVerifier;

    for iter in 0..config.iterations {
        let mut bytes = match iter % 3 {
            0 => {
                let len = rng.next_usize(512);
                let mut buf = Vec::with_capacity(len);
                for _ in 0..len {
                    buf.push(rng.next_u8());
                }
                buf
            }
            1 => gen_valid_native_02(&mut rng),
            _ => gen_valid_imported_02(&mut rng)?,
        };

        if iter % 3 != 0 && !bytes.is_empty() && rng.next_bool() {
            let mutations = 1 + rng.next_usize(6);
            for _ in 0..mutations {
                let pos = rng.next_usize(bytes.len());
                bytes[pos] = rng.next_u8();
            }
        }

        if let Ok(validated) = validate_evidence_schema_bytes(&bytes) {
            let projection = project_to_ocsf(&validated);
            assert!(projection.to_json_object().to_canonical_string().is_ok());
            if validated.origin() == AuthorityOrigin::Imported {
                assert_eq!(
                    reject_execution_authority_from_evidence(&bytes),
                    Err(EvidenceError::ImportedExecutionAuthorityForbidden)
                );
            }
        }
        let _ = reject_execution_authority_from_evidence(&bytes);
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
