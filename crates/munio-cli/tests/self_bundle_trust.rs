//! Integration tests for `munio self bundle`, `munio self trust`, and authenticated
//! `munio self evidence verify` commands wired through `SelfExecutionContext`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use munio_bundle::{
    ArtifactClass, BundleRole, MNB1_SCHEMA_VERSION, RoleSigningKey, TufKeySpec, TufRoleSpec,
    TufRootMetadata,
};
use munio_cli::{
    CliIo, DynFreshnessAnchor, DynFreshnessAnchorError, SelfExecutionContext,
    run_with_args_and_context,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::mcj1::{JsonValue, parse};
use munio_contracts::ports::{
    AnchorAckRecord, AnchorAckState, AssertedAnchorCheckpoint, AssertedRestoreAnchorRead,
    FloorCheckpoint, FloorReader, FreshnessAnchor, FreshnessAnchorError, FreshnessAnchorErrorKind,
    PendingAdvance,
};
use munio_crypto::digest::{try_sha512, try_sha512_parts};
use munio_crypto::registry::{EnvelopeSuite, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::mne::{
    AEAD_SUITE_AES_256_GCM, AEAD_TAG_LEN, AeadCipher, CustodyEnvelopeError, KemComponent,
    KemEncapsulationOutput, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPSULATION_KEY_LEN,
    ML_KEM_768_SHARED_SECRET_LEN, RecipientPublicComponent, X25519_CIPHERTEXT_LEN,
    X25519_PUBLIC_KEY_LEN, X25519_SHARED_SECRET_LEN, seal_envelope,
};
use munio_custody::secret::{SecretBytes, SecretVec};
use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};
use munio_evidence::base64::encode_standard;
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
};
use munio_store_local::LocalFloorStore;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        #[cfg(unix)]
        use std::os::unix::fs::DirBuilderExt;

        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = base.join(format!("munio-cli-{prefix}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn invoke_ctx(
    args: &[&str],
    stdin_bytes: &[u8],
    ctx: &mut SelfExecutionContext<'_>,
) -> (MunioExitCode, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut stdin = Cursor::new(stdin_bytes);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_args_and_context(&owned, &[], &mut io, ctx);
    (
        code,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

struct DeterministicTestSig;

impl DeterministicTestSig {
    fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
        try_sha512_parts(&[
            b"munio-cli-test-pk\0",
            algorithm.as_bytes(),
            b"\0",
            secret_key,
        ])
        .map_or_else(|_| Vec::new(), |d| d.as_bytes().to_vec())
    }

    fn compute(
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Vec<u8> {
        let ctx = context.unwrap_or(b"");
        try_sha512_parts(&[
            b"munio-cli-test-sig\0",
            algorithm.as_bytes(),
            b"\0",
            public_key,
            b"\0",
            ctx,
            b"\0",
            message,
        ])
        .map_or_else(|_| Vec::new(), |d| d.as_bytes().to_vec())
    }
}

impl SignatureSigner for DeterministicTestSig {
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CustodySignError> {
        let pk = Self::derive_pk(algorithm, secret_key);
        Ok(Self::compute(algorithm, &pk, message, context))
    }
}

impl SignatureVerifier for DeterministicTestSig {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::compute(algorithm, public_key, message, context) == signature
    }
}

struct StubKem {
    alg: &'static str,
    ct_len: usize,
    ss_len: usize,
}

impl KemComponent for StubKem {
    fn algorithm(&self) -> &'static str {
        self.alg
    }

    fn encapsulate(
        &self,
        public_key: &[u8],
    ) -> Result<KemEncapsulationOutput, CustodyEnvelopeError> {
        let mut ct = vec![0x5Au8; self.ct_len];
        ct[0] = public_key.first().copied().unwrap_or(0);
        let ss = vec![ct[0] ^ 0xA5; self.ss_len];
        Ok(KemEncapsulationOutput {
            ciphertext: ct,
            shared_secret: SecretVec::new(ss),
        })
    }

    fn decapsulate(
        &self,
        _secret_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, CustodyEnvelopeError> {
        if ciphertext.len() != self.ct_len {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let ss = vec![ciphertext[0] ^ 0xA5; self.ss_len];
        Ok(SecretVec::new(ss))
    }
}

struct StubAead;

impl AeadCipher for StubAead {
    fn suite_id(&self) -> &str {
        AEAD_SUITE_AES_256_GCM
    }

    fn seal(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
        let ct: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key.as_bytes()[i % 32] ^ nonce[i % 12])
            .collect();
        let mut tag = [0u8; AEAD_TAG_LEN];
        for (i, b) in aad.iter().chain(ct.iter()).enumerate() {
            tag[i % AEAD_TAG_LEN] ^= *b ^ key.as_bytes()[i % 32];
        }
        Ok((ct, tag))
    }

    fn open(
        &self,
        key: &SecretBytes<32>,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<SecretVec, CustodyEnvelopeError> {
        let mut expected = [0u8; AEAD_TAG_LEN];
        for (i, b) in aad.iter().chain(ciphertext.iter()).enumerate() {
            expected[i % AEAD_TAG_LEN] ^= *b ^ key.as_bytes()[i % 32];
        }
        if &expected != tag {
            return Err(CustodyEnvelopeError::Integrity);
        }
        let pt: Vec<u8> = ciphertext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key.as_bytes()[i % 32] ^ nonce[i % 12])
            .collect();
        Ok(SecretVec::new(pt))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemAnchorError {
    Conflict,
    ConfirmedRefusal,
    Uncertain,
}

impl fmt::Display for MemAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict => f.write_str("anchor digest conflict"),
            Self::ConfirmedRefusal => f.write_str("anchor confirmed refusal"),
            Self::Uncertain => f.write_str("anchor outcome uncertain"),
        }
    }
}

impl FreshnessAnchorError for MemAnchorError {
    fn kind(&self) -> FreshnessAnchorErrorKind {
        match self {
            Self::Conflict => FreshnessAnchorErrorKind::Conflict,
            Self::ConfirmedRefusal => FreshnessAnchorErrorKind::ConfirmedRefusal,
            Self::Uncertain => FreshnessAnchorErrorKind::Uncertain,
        }
    }
}

#[derive(Default)]
struct MemAnchor {
    floors: BTreeMap<TenantId, FloorCheckpoint>,
    fail_read: bool,
    fail_ack_err: Option<MemAnchorError>,
    ack_count: usize,
}

impl FreshnessAnchor for MemAnchor {
    type Error = MemAnchorError;

    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
        if self.fail_read {
            return Err(MemAnchorError::Uncertain);
        }
        self.floors
            .get(tenant_id)
            .cloned()
            .map(|cp| {
                AssertedAnchorCheckpoint::asserted_verified(cp)
                    .map_err(|_| MemAnchorError::ConfirmedRefusal)
            })
            .transpose()
    }

    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error> {
        if let Some(err) = self.fail_ack_err {
            return Err(err);
        }
        if let Some(existing) = self.floors.get(&pending.tenant_id) {
            if pending.sequence < existing.epoch {
                return Err(MemAnchorError::ConfirmedRefusal);
            }
            if pending.sequence == existing.epoch
                && pending.checkpoint_digest != existing.state_digest
            {
                return Err(MemAnchorError::Conflict);
            }
        }
        self.ack_count += 1;
        let cp = FloorCheckpoint {
            tenant_id: pending.tenant_id.clone(),
            epoch: pending.sequence,
            state_digest: pending.checkpoint_digest,
        };
        self.floors.insert(pending.tenant_id.clone(), cp);
        let record = AnchorAckRecord::asserted_verified(
            pending.tenant_id.clone(),
            pending.trust_root_id,
            pending.role_id,
            pending.sequence,
            pending.checkpoint_digest,
        );
        Ok(AnchorAckState::asserted_verified(record))
    }
}

struct AcceptEvidenceVerifier;

impl EvidenceSignatureVerifier for AcceptEvidenceVerifier {
    fn verify_signature(
        &self,
        _context: SignatureContext,
        _signing_payload: &[u8],
        _signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        Ok(())
    }
}

struct RejectEvidenceVerifier;

impl EvidenceSignatureVerifier for RejectEvidenceVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        _signing_payload: &[u8],
        _signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        Err(EvidenceError::SignatureVerificationFailed { context })
    }
}

fn build_role_keys(
    suite: SignatureSuite,
    version: u64,
    trust_floor_epoch: u64,
    seed_suffix: &str,
) -> (TufRootMetadata, Vec<RoleSigningKey>) {
    let mut keys = BTreeMap::new();
    let mut roles = BTreeMap::new();
    let mut signers = Vec::new();
    for role in BundleRole::ALL {
        let key_id = format!("key-{}-{seed_suffix}", role.as_str());
        let mut trusted_components = Vec::new();
        let mut signing_components = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let comp_id = format!("{key_id}-c{idx}");
            let secret = format!("{}-{}-{}-{seed_suffix}", role.as_str(), alg, idx).into_bytes();
            let pk = DeterministicTestSig::derive_pk(alg, &secret);
            trusted_components.push(TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: comp_id.clone(),
                public_key: pk,
            });
            signing_components.push(SigningComponentKey {
                algorithm: alg.to_owned(),
                key_id: comp_id,
                secret_key: SecretVec::new(secret),
            });
        }
        keys.insert(
            key_id.clone(),
            TufKeySpec {
                suite,
                components: trusted_components,
            },
        );
        roles.insert(
            role,
            TufRoleSpec {
                key_ids: vec![key_id.clone()],
                threshold: 1,
            },
        );
        signers.push(RoleSigningKey {
            role,
            key_id,
            suite,
            signing_keys: signing_components,
            exception_ref: None,
            assurance_label: None,
        });
    }
    let root = TufRootMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version,
        artifact_class: ArtifactClass::PolicyBundle,
        expires_at_epoch_secs: 2_000_000_000,
        trust_floor_epoch,
        revocation_epoch: 0,
        keys,
        roles,
        critical_extensions: Vec::new(),
    };
    (root, signers)
}

fn role_signers_to_json(signers: &[RoleSigningKey]) -> JsonValue {
    let mut arr = Vec::with_capacity(signers.len());
    for rs in signers {
        let mut keys = Vec::with_capacity(rs.signing_keys.len());
        for sk in &rs.signing_keys {
            let mut k_obj = BTreeMap::new();
            k_obj.insert(
                "algorithm".to_owned(),
                JsonValue::String(sk.algorithm.clone()),
            );
            k_obj.insert("key_id".to_owned(), JsonValue::String(sk.key_id.clone()));
            k_obj.insert(
                "secret_key_b64".to_owned(),
                JsonValue::String(encode_standard(sk.secret_key.as_slice())),
            );
            keys.push(JsonValue::Object(k_obj));
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            "role".to_owned(),
            JsonValue::String(rs.role.as_str().to_owned()),
        );
        obj.insert("key_id".to_owned(), JsonValue::String(rs.key_id.clone()));
        obj.insert(
            "suite".to_owned(),
            JsonValue::String(rs.suite.as_str().to_owned()),
        );
        obj.insert("signing_keys".to_owned(), JsonValue::Array(keys));
        arr.push(JsonValue::Object(obj));
    }
    JsonValue::Array(arr)
}

fn root_to_json_value(
    root: &TufRootMetadata,
) -> Result<(JsonValue, Sha512Digest), Box<dyn std::error::Error>> {
    let bytes = root.to_mcj1_bytes()?;
    let sha = try_sha512(&bytes)?;
    let val = parse(std::str::from_utf8(&bytes)?)?;
    Ok((val, sha))
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder for MNB-1 export requests"
)]
fn build_export_request_json(
    bundle_id: &str,
    artifact_class: &str,
    storage_posture: &str,
    tenant_id: &str,
    crypto_profile_epoch: i64,
    roots: &[&TufRootMetadata],
    ts_ver: i64,
    sn_ver: i64,
    tg_ver: i64,
    ts_exp: i64,
    objects: Vec<JsonValue>,
    signers: &[RoleSigningKey],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut root_vals = Vec::with_capacity(roots.len());
    for root in roots {
        let (val, _) = root_to_json_value(root)?;
        root_vals.push(val);
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        "bundle_id".to_owned(),
        JsonValue::String(bundle_id.to_owned()),
    );
    obj.insert(
        "artifact_class".to_owned(),
        JsonValue::String(artifact_class.to_owned()),
    );
    obj.insert(
        "storage_posture".to_owned(),
        JsonValue::String(storage_posture.to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.to_owned()),
    );
    obj.insert(
        "created_at_epoch_secs".to_owned(),
        JsonValue::Int(1_750_000_000),
    );
    obj.insert(
        "crypto_profile".to_owned(),
        JsonValue::String("hybrid-defense-in-depth".to_owned()),
    );
    obj.insert(
        "crypto_profile_epoch".to_owned(),
        JsonValue::Int(crypto_profile_epoch),
    );
    if crypto_profile_epoch > 0 {
        let sel_ref = try_sha512(format!("selection:{crypto_profile_epoch}").as_bytes())?;
        obj.insert(
            "crypto_selection_ref".to_owned(),
            JsonValue::String(sel_ref.to_hex()),
        );
    }
    obj.insert("root_chain".to_owned(), JsonValue::Array(root_vals));
    obj.insert("timestamp_version".to_owned(), JsonValue::Int(ts_ver));
    obj.insert(
        "timestamp_expires_at_epoch_secs".to_owned(),
        JsonValue::Int(ts_exp),
    );
    obj.insert("snapshot_version".to_owned(), JsonValue::Int(sn_ver));
    obj.insert(
        "snapshot_expires_at_epoch_secs".to_owned(),
        JsonValue::Int(2_000_000_000),
    );
    obj.insert("targets_version".to_owned(), JsonValue::Int(tg_ver));
    obj.insert(
        "targets_expires_at_epoch_secs".to_owned(),
        JsonValue::Int(2_000_000_000),
    );
    obj.insert("objects".to_owned(), JsonValue::Array(objects));
    obj.insert("role_signers".to_owned(), role_signers_to_json(signers));
    Ok(JsonValue::Object(obj).to_canonical_string()?)
}

fn build_policy_json(
    tenant_id: &str,
    root: &TufRootMetadata,
    min_crypto_profile_epoch: i64,
) -> Result<String, Box<dyn std::error::Error>> {
    let (root_val, root_sha) = root_to_json_value(root)?;
    let mut pinned_entry = BTreeMap::new();
    pinned_entry.insert("root".to_owned(), root_val);
    pinned_entry.insert(
        "root_sha512".to_owned(),
        JsonValue::String(root_sha.to_hex()),
    );
    let mut pinned_roots = BTreeMap::new();
    pinned_roots.insert(
        root.artifact_class.as_str().to_owned(),
        JsonValue::Object(pinned_entry),
    );
    let mut obj = BTreeMap::new();
    obj.insert(
        "destination_tenant_id".to_owned(),
        JsonValue::String(tenant_id.to_owned()),
    );
    obj.insert("pinned_roots".to_owned(), JsonValue::Object(pinned_roots));
    obj.insert(
        "min_crypto_profile_epoch".to_owned(),
        JsonValue::Int(min_crypto_profile_epoch),
    );
    Ok(JsonValue::Object(obj).to_canonical_string()?)
}

fn make_plan_object_json(tenant_id: &str, plan_id: &str) -> JsonValue {
    let clear_plan = format!(
        r#"{{"schema_version":1,"tenant_id":"{tenant_id}","plan_id":"{plan_id}","actions":[{{"action_id":"a1","target":"host-1","kind":"verify","priority":1}}]}}"#
    );
    let mut origin = BTreeMap::new();
    origin.insert(
        "kind".to_owned(),
        JsonValue::String("plan-bytes".to_owned()),
    );
    origin.insert(
        "bytes_b64".to_owned(),
        JsonValue::String(encode_standard(clear_plan.as_bytes())),
    );
    let mut obj = BTreeMap::new();
    obj.insert(
        "algorithm".to_owned(),
        JsonValue::String("sha256".to_owned()),
    );
    obj.insert("origin".to_owned(), JsonValue::Object(origin));
    JsonValue::Object(obj)
}

fn resolve_real_external_executable() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cargo_raw = std::env::var_os("CARGO").ok_or("CARGO env var not set")?;
    let canon = fs::canonicalize(cargo_raw)?;
    Ok(canon)
}

#[test]
fn self_bundle_full_lifecycle_root_rotation_rollback_and_keyless_reexport()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("bundle-lifecycle")?;
    let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
    let tenant_id = TenantId::parse(tenant_str)?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let sig = DeterministicTestSig;

    let (root_v1, signers_v1) = build_role_keys(suite, 1, 1, "v1");
    let (_, root_v1_sha) = root_to_json_value(&root_v1)?;
    let (root_v2, signers_v2) = build_role_keys(suite, 2, 2, "v2");
    let (_, root_v2_sha) = root_to_json_value(&root_v2)?;

    // 1. Export bundle #1 (root v1, epoch 1, genesis crypto_profile_epoch 0)
    let req1 = build_export_request_json(
        "bundle-cli-01",
        "policy-bundle",
        "ephemeral-transit",
        tenant_str,
        0,
        &[&root_v1],
        7,
        5,
        3,
        2_000_000_000,
        vec![make_plan_object_json(tenant_str, "plan-cli-01")],
        &signers_v1,
    )?;
    let bundle1_path = tmp.path().join("bundle-1.mnb1");
    let bundle1_str = bundle1_path.to_string_lossy().into_owned();
    let mut export_ctx = SelfExecutionContext {
        signature_signer: Some(&sig),
        signature_verifier: Some(&sig),
        ..SelfExecutionContext::default()
    };
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &bundle1_str,
        ],
        req1.as_bytes(),
        &mut export_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "export stderr: {err}");
    assert!(out.contains(r#""status":"exported""#));
    assert!(out.contains(r#""bundle_id":"bundle-cli-01""#));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bundle1_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported bundle must be created 0o600");
    }

    let policy_path = tmp.path().join("policy.json");
    let policy_str = policy_path.to_string_lossy().into_owned();
    let policy_json = build_policy_json(tenant_str, &root_v1, 0)?;
    fs::write(&policy_path, &policy_json)?;

    // 2. Verify read-only (`storage_mutated: false`, `auto_apply_permitted: false`, 0 approvals)
    // Defaults to live system wall clock (`verification_time_mode: "live_clock"`).
    let mut verify_ctx = SelfExecutionContext {
        signature_verifier: Some(&sig),
        ..SelfExecutionContext::default()
    };
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "verify",
            "--policy",
            &policy_str,
            &bundle1_str,
        ],
        b"",
        &mut verify_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "verify stderr: {err}");
    let JsonValue::Object(vmap) = parse(out.trim())? else {
        return Err("expected JSON object from verify".into());
    };
    assert_eq!(
        vmap.get("status"),
        Some(&JsonValue::String("verified".to_owned()))
    );
    assert_eq!(
        vmap.get("verification_time_mode"),
        Some(&JsonValue::String("live_clock".to_owned()))
    );
    assert!(matches!(
        vmap.get("verification_epoch_secs"),
        Some(JsonValue::Int(epoch)) if *epoch > 1_700_000_000
    ));
    assert_eq!(vmap.get("storage_mutated"), Some(&JsonValue::Bool(false)));
    assert_eq!(
        vmap.get("auto_apply_permitted"),
        Some(&JsonValue::Bool(false))
    );
    assert_eq!(
        vmap.get("imported_approvals_count"),
        Some(&JsonValue::Int(0))
    );
    assert_eq!(vmap.get("active_root_version"), Some(&JsonValue::Int(1)));
    assert_eq!(vmap.get("final_floor_epoch"), Some(&JsonValue::Int(1)));
    assert_eq!(vmap.get("timestamp_version"), Some(&JsonValue::Int(7)));
    assert_eq!(vmap.get("snapshot_version"), Some(&JsonValue::Int(5)));
    assert_eq!(vmap.get("targets_version"), Some(&JsonValue::Int(3)));

    // 2b. Verify explicit `--offline-eval-time` mode (past expiry fails closed, valid succeeds).
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "verify",
            "--policy",
            &policy_str,
            "--offline-eval-time",
            "1750000010",
            &bundle1_str,
        ],
        b"",
        &mut verify_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "offline verify stderr: {err}");
    assert!(out.contains(r#""verification_time_mode":"offline_fixed_eval""#));
    assert!(out.contains(r#""verification_epoch_secs":1750000010"#));
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "verify",
            "--policy",
            &policy_str,
            "--offline-eval-time",
            "2000005000",
            &bundle1_str,
        ],
        b"",
        &mut verify_ctx,
    );
    assert_eq!(
        code,
        MunioExitCode::PolicyRefused,
        "expired offline verify stderr: {err}"
    );

    // 3a. Floor-advancing import omitting --trust-root-id / --role-id MUST fail closed with UsageError.
    let repo_missing_ids = tmp.path().join("repo-missing-ids");
    let repo_missing_ids_str = repo_missing_ids.to_string_lossy().into_owned();
    let mut dummy_anchor = MemAnchor::default();
    {
        let mut missing_id_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut dummy_anchor),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_missing_ids_str,
                "--policy",
                &policy_str,
                &bundle1_str,
            ],
            b"",
            &mut missing_id_ctx,
        );
        assert_eq!(code, MunioExitCode::UsageError, "stderr: {err}");
        assert!(
            err.contains("trust_root_and_role_id_required"),
            "stderr: {err}"
        );
    }
    assert_eq!(dummy_anchor.ack_count, 0);
    assert_eq!(
        LocalFloorStore::open(repo_missing_ids.join("floors"))?.current_floor(&tenant_id)?,
        None
    );

    // 3b. Import WITHOUT freshness anchor MUST fail closed leaving zero committed state
    let repo_no_anchor = tmp.path().join("repo-no-anchor");
    let repo_no_anchor_str = repo_no_anchor.to_string_lossy().into_owned();
    let (code, _out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "import",
            "--repo-dir",
            &repo_no_anchor_str,
            "--policy",
            &policy_str,
            "--trust-root-id",
            "1",
            "--role-id",
            "1",
            &bundle1_str,
        ],
        b"",
        &mut verify_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(
        err.contains("anchor_required_for_floor_advance"),
        "stderr: {err}"
    );
    let floor_check = LocalFloorStore::open(repo_no_anchor.join("floors"))?;
    assert_eq!(floor_check.current_floor(&tenant_id)?, None);

    // 4. Import WITH rejecting anchor MUST fail closed leaving zero committed state
    let repo_refused_anchor = tmp.path().join("repo-refused-anchor");
    let repo_refused_anchor_str = repo_refused_anchor.to_string_lossy().into_owned();
    let mut refusing_anchor = MemAnchor {
        fail_ack_err: Some(MemAnchorError::ConfirmedRefusal),
        ..MemAnchor::default()
    };
    let mut refused_ctx = SelfExecutionContext {
        signature_verifier: Some(&sig),
        freshness_anchor: Some(&mut refusing_anchor),
        ..SelfExecutionContext::default()
    };
    let (code, _out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "import",
            "--repo-dir",
            &repo_refused_anchor_str,
            "--policy",
            &policy_str,
            "--trust-root-id",
            "1",
            "--role-id",
            "1",
            &bundle1_str,
        ],
        b"",
        &mut refused_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    let floor_check2 = LocalFloorStore::open(repo_refused_anchor.join("floors"))?;
    assert_eq!(floor_check2.current_floor(&tenant_id)?, None);

    // 5. Import WITH healthy freshness anchor succeeds using live clock and advances local floor to epoch 1
    let repo_dir = tmp.path().join("repo");
    let repo_str = repo_dir.to_string_lossy().into_owned();
    let mut anchor = MemAnchor::default();
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, out, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                "--trust-root-id",
                "1",
                "--role-id",
                "1",
                &bundle1_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(code, MunioExitCode::Ok, "import stderr: {err}");
        let JsonValue::Object(imap) = parse(out.trim())? else {
            return Err("expected JSON object from import".into());
        };
        assert_eq!(
            imap.get("status"),
            Some(&JsonValue::String("imported".to_owned()))
        );
        assert_eq!(
            imap.get("verification_time_mode"),
            Some(&JsonValue::String("live_clock".to_owned()))
        );
        assert_eq!(imap.get("storage_mutated"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            imap.get("auto_apply_permitted"),
            Some(&JsonValue::Bool(false))
        );
        assert_eq!(
            imap.get("imported_approvals_count"),
            Some(&JsonValue::Int(0))
        );
        assert_eq!(imap.get("floor_advanced"), Some(&JsonValue::Bool(true)));
        assert_eq!(imap.get("committed_floor_epoch"), Some(&JsonValue::Int(1)));
    }
    assert_eq!(anchor.ack_count, 1);
    let floor_store = LocalFloorStore::open(repo_dir.join("floors"))?;
    let cp1 = floor_store
        .current_floor(&tenant_id)?
        .ok_or("expected committed floor checkpoint at epoch 1")?;
    assert_eq!(cp1.epoch, 1);
    assert_eq!(cp1.state_digest, root_v1_sha);

    // 6. Lossless deterministic re-export from store with ZERO signing keys (`default()` context)
    let reexp_path = tmp.path().join("reexported-1.mnb1");
    let reexp_str = reexp_path.to_string_lossy().into_owned();
    let mut empty_ctx = SelfExecutionContext::default();
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--from-store",
            &repo_str,
            "--bundle-id",
            "bundle-cli-01",
            "--compare-original",
            &bundle1_str,
            "--out",
            &reexp_str,
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "reexport stderr: {err}");
    assert!(out.contains(r#""status":"reexported""#));
    assert!(out.contains(r#""archive_bytes_identical":true"#));
    assert_eq!(fs::read(&bundle1_path)?, fs::read(&reexp_path)?);

    // 7. Downgrade attack (older timestamp_version=6) MUST fail against persisted TUF state
    let req_downgrade = build_export_request_json(
        "bundle-cli-downgrade",
        "policy-bundle",
        "ephemeral-transit",
        tenant_str,
        0,
        &[&root_v1],
        6,
        5,
        3,
        2_000_000_000,
        vec![make_plan_object_json(tenant_str, "plan-cli-dg")],
        &signers_v1,
    )?;
    let dg_path = tmp.path().join("bundle-dg.mnb1");
    let dg_str = dg_path.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &dg_str,
        ],
        req_downgrade.as_bytes(),
        &mut export_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "export dg stderr: {err}");
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &dg_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::PolicyRefused,
            "downgrade stderr: {err}"
        );
    }

    // 8a. Freeze attack (injected clock past expiry) MUST fail
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            now_epoch_secs: Some(2_000_005_000),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &bundle1_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "freeze stderr: {err}");
    }

    // 8b. Clock rollback behind durable verification-clock lower bound MUST fail closed
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            now_epoch_secs: Some(1_750_000_001),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &bundle1_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::PolicyRefused,
            "clock regression stderr: {err}"
        );
        assert!(
            err.contains("verification_clock_regressed"),
            "stderr: {err}"
        );
    }

    // 9. Non-genesis crypto_profile_epoch without verified profile selection witness MUST fail closed
    let req_prof_unverified = build_export_request_json(
        "bundle-cli-prof-unverified",
        "policy-bundle",
        "ephemeral-transit",
        tenant_str,
        1,
        &[&root_v1],
        8,
        6,
        4,
        2_000_000_000,
        vec![make_plan_object_json(tenant_str, "plan-cli-profrb")],
        &signers_v1,
    )?;
    let prof_rb_path = tmp.path().join("bundle-profrb.mnb1");
    let prof_rb_str = prof_rb_path.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &prof_rb_str,
        ],
        req_prof_unverified.as_bytes(),
        &mut export_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "export profrb stderr: {err}");
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &prof_rb_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "profrb stderr: {err}");
    }

    // 10. Root rotation v1 (epoch 1) -> v2 (epoch 2) advances local floor & anchor to epoch 2
    let (_, mut combined_signers) = build_role_keys(suite, 2, 2, "v2");
    combined_signers.extend(
        build_role_keys(suite, 1, 1, "v1")
            .1
            .into_iter()
            .filter(|s| s.role == BundleRole::Root),
    );
    let req_rot = build_export_request_json(
        "bundle-cli-rot2",
        "policy-bundle",
        "ephemeral-transit",
        tenant_str,
        0,
        &[&root_v1, &root_v2],
        9,
        7,
        5,
        2_000_000_000,
        vec![make_plan_object_json(tenant_str, "plan-cli-rot2")],
        &combined_signers,
    )?;
    let rot_path = tmp.path().join("bundle-rot2.mnb1");
    let rot_str = rot_path.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &rot_str,
        ],
        req_rot.as_bytes(),
        &mut export_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "export rot stderr: {err}");
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, out, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                "--trust-root-id",
                "1",
                "--role-id",
                "1",
                &rot_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(code, MunioExitCode::Ok, "import rot stderr: {err}");
        assert!(out.contains(r#""floor_advanced":true"#));
        assert!(out.contains(r#""committed_floor_epoch":2"#));
        assert!(out.contains(r#""active_root_version":2"#));
    }
    let cp2 = floor_store
        .current_floor(&tenant_id)?
        .ok_or("expected committed floor checkpoint at epoch 2")?;
    assert_eq!(cp2.epoch, 2);
    assert_eq!(cp2.state_digest, root_v2_sha);

    // 11. Same-epoch subsequent import (v2 epoch 2, higher metadata versions) needs no floor advance
    let req_same_epoch = build_export_request_json(
        "bundle-cli-v2-next",
        "policy-bundle",
        "ephemeral-transit",
        tenant_str,
        0,
        &[&root_v2],
        10,
        8,
        6,
        2_000_000_000,
        vec![make_plan_object_json(tenant_str, "plan-cli-v2-next")],
        &signers_v2,
    )?;
    let next_path = tmp.path().join("bundle-v2-next.mnb1");
    let next_str = next_path.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &next_str,
        ],
        req_same_epoch.as_bytes(),
        &mut export_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "export next stderr: {err}");
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, out, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &next_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(code, MunioExitCode::Ok, "import next stderr: {err}");
        assert!(out.contains(r#""floor_advanced":false"#));
        assert!(out.contains(r#""committed_floor_epoch":2"#));
    }
    assert_eq!(anchor.ack_count, 2);

    // 12. Re-importing old root_v1 bundle AFTER rotation to root_v2 MUST fail closed!
    {
        let mut import_ctx = SelfExecutionContext {
            signature_verifier: Some(&sig),
            freshness_anchor: Some(&mut anchor),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "import",
                "--repo-dir",
                &repo_str,
                "--policy",
                &policy_str,
                &bundle1_str,
            ],
            b"",
            &mut import_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::PolicyRefused,
            "root rollback stderr: {err}"
        );
    }

    Ok(())
}

#[test]
fn self_bundle_export_and_envelope_enforce_protected_class_stop_gate_exit_8()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("stop-gate")?;
    let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (root, signers) = build_role_keys(suite, 1, 1, "sg");
    let out_path = tmp.path().join("blocked.out");
    let out_str = out_path.to_string_lossy().into_owned();
    let mut empty_ctx = SelfExecutionContext::default();

    // Protected storage posture (`at-rest`) and protected artifact classes (`state-snapshot`,
    // `evidence-export`) fail closed with exit 8 even with ZERO signing providers.
    for (class, posture) in [
        ("policy-bundle", "at-rest"),
        ("state-snapshot", "ephemeral-transit"),
        ("evidence-export", "ephemeral-transit"),
    ] {
        let req = build_export_request_json(
            "bundle-blocked",
            class,
            posture,
            tenant_str,
            0,
            &[&root],
            1,
            1,
            1,
            2_000_000_000,
            vec![make_plan_object_json(tenant_str, "plan-blocked")],
            &signers,
        )?;
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "export",
                "--request",
                "-",
                "--out",
                &out_str,
            ],
            req.as_bytes(),
            &mut empty_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::CryptoProfileUnavailable,
            "class={class} posture={posture} stderr={err}"
        );
        assert!(err.contains("LIM-PROTECTED-CLASS-HQC"), "stderr: {err}");
        assert!(!out_path.exists());
    }

    // Protected origin payloads fail closed with exit 8 on both `export` and `envelope-seal`.
    let sealed_ref_plan = format!(
        r#"{{"schema_version":1,"tenant_id":"{tenant_str}","plan_id":"plan-ext","sealed_refs":["env-1"],"actions":[{{"action_id":"a1","target":"host-1","kind":"verify","priority":1}}]}}"#
    );
    let protected_origins: [(&str, Vec<u8>); 7] = [
        ("escrow-secret", b"secret".to_vec()),
        ("sealed-resource-value", b"secret".to_vec()),
        ("bundle-at-rest", b"secret".to_vec()),
        ("backup", b"secret".to_vec()),
        ("evidence-with-PII", b"secret".to_vec()),
        ("plan-with-sealed-refs", b"secret".to_vec()),
        ("plan-bytes", sealed_ref_plan.into_bytes()),
    ];

    for (kind, payload) in protected_origins {
        let seal_req = format!(
            r#"{{"sender_id":"s1","receiver_id":"r1","chunk_size":1024,"origin":{{"kind":"{kind}","bytes_b64":"{}"}},"recipient_keys":[]}}"#,
            encode_standard(&payload)
        );
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "envelope-seal",
                "--request",
                "-",
                "--out",
                &out_str,
            ],
            seal_req.as_bytes(),
            &mut empty_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::CryptoProfileUnavailable,
            "envelope-seal kind={kind} stderr={err}"
        );
        assert!(err.contains("LIM-PROTECTED-CLASS-HQC"), "stderr: {err}");

        let mut origin_map = BTreeMap::new();
        origin_map.insert("kind".to_owned(), JsonValue::String(kind.to_owned()));
        origin_map.insert(
            "bytes_b64".to_owned(),
            JsonValue::String(encode_standard(&payload)),
        );
        let mut obj_map = BTreeMap::new();
        obj_map.insert(
            "algorithm".to_owned(),
            JsonValue::String("sha256".to_owned()),
        );
        obj_map.insert("origin".to_owned(), JsonValue::Object(origin_map));
        let exp_req = build_export_request_json(
            "bundle-blocked-origin",
            "policy-bundle",
            "ephemeral-transit",
            tenant_str,
            0,
            &[&root],
            1,
            1,
            1,
            2_000_000_000,
            vec![JsonValue::Object(obj_map)],
            &signers,
        )?;
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "export",
                "--request",
                "-",
                "--out",
                &out_str,
            ],
            exp_req.as_bytes(),
            &mut empty_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::CryptoProfileUnavailable,
            "export kind={kind} stderr={err}"
        );
        assert!(err.contains("LIM-PROTECTED-CLASS-HQC"), "stderr: {err}");
    }
    Ok(())
}

#[test]
fn self_bundle_envelope_seal_open_round_trip_and_untagged_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("envelope")?;
    let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

    let x25519 = StubKem {
        alg: "x25519",
        ct_len: X25519_CIPHERTEXT_LEN,
        ss_len: X25519_SHARED_SECRET_LEN,
    };
    let mlkem = StubKem {
        alg: "ml-kem-768",
        ct_len: ML_KEM_768_CIPHERTEXT_LEN,
        ss_len: ML_KEM_768_SHARED_SECRET_LEN,
    };
    let kems: [&dyn KemComponent; 2] = [&x25519, &mlkem];
    let aead = StubAead;

    let pub_x = vec![0x11u8; X25519_PUBLIC_KEY_LEN];
    let pub_m = vec![0x22u8; ML_KEM_768_ENCAPSULATION_KEY_LEN];
    let sec_x = vec![0x11u8; 32];
    let sec_m = vec![0x22u8; 64];

    let seal_req = format!(
        r#"{{"sender_id":"sender-1","receiver_id":"receiver-1","public_header_b64":"{}","chunk_size":1024,"origin":{{"kind":"clear-tenant-id","value":"{tenant_str}"}},"recipient_keys":[{{"algorithm":"x25519","public_key_b64":"{}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{}"}}]}}"#,
        encode_standard(b"custom-hdr"),
        encode_standard(&pub_x),
        encode_standard(&pub_m),
    );
    let env_path = tmp.path().join("sealed.mne2");
    let env_str = env_path.to_string_lossy().into_owned();

    // Missing providers fails closed on valid unprotected seal request.
    let mut empty_ctx = SelfExecutionContext::default();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-seal",
            "--request",
            "-",
            "--out",
            &env_str,
        ],
        seal_req.as_bytes(),
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(err.contains("envelope_provider_unavailable"));

    let mut env_ctx = SelfExecutionContext {
        kem_providers: &kems,
        aead_cipher: Some(&aead),
        ..SelfExecutionContext::default()
    };
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-seal",
            "--request",
            "-",
            "--out",
            &env_str,
        ],
        seal_req.as_bytes(),
        &mut env_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "seal stderr: {err}");
    assert!(out.contains(r#""status":"sealed""#));
    assert!(out.contains(r#""sender_id":"sender-1""#));

    let open_req = format!(
        r#"{{"expected_sender_id":"sender-1","expected_receiver_id":"receiver-1","recipient_public_keys":[{{"algorithm":"x25519","public_key_b64":"{}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{}"}}],"recipient_secret_keys":[{{"algorithm":"x25519","secret_key_b64":"{}"}},{{"algorithm":"ml-kem-768","secret_key_b64":"{}"}}]}}"#,
        encode_standard(&pub_x),
        encode_standard(&pub_m),
        encode_standard(&sec_x),
        encode_standard(&sec_m),
    );
    let open_req_path = tmp.path().join("open-req.json");
    let open_req_str = open_req_path.to_string_lossy().into_owned();
    fs::write(&open_req_path, &open_req)?;

    let pt_path = tmp.path().join("opened.bin");
    let pt_str = pt_path.to_string_lossy().into_owned();
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            &open_req_str,
            "--out",
            &pt_str,
            &env_str,
        ],
        b"",
        &mut env_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "open stderr: {err}");
    assert!(out.contains(r#""status":"opened""#));
    assert!(out.contains(&encode_standard(b"custom-hdr")));
    assert!(
        !out.contains("plaintext_sha512"),
        "plaintext_sha512 must be omitted unless --emit-plaintext-digest is requested: {out}"
    );
    let mut expected_pt = b"munio:app:clear:tenant-id:v1\0".to_vec();
    expected_pt.extend_from_slice(tenant_str.as_bytes());
    assert_eq!(fs::read(&pt_path)?, expected_pt);

    // Explicit --emit-plaintext-digest emits plaintext_sha512; duplicate flag fails with UsageError.
    let (code, out_with_digest, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            &open_req_str,
            "--emit-plaintext-digest",
            &env_str,
        ],
        b"",
        &mut env_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "open digest stderr: {err}");
    let expected_pt_sha = try_sha512(&expected_pt)?.to_hex();
    assert!(
        out_with_digest.contains(&format!(r#""plaintext_sha512":"{expected_pt_sha}""#)),
        "stdout: {out_with_digest}"
    );
    let (code, _, _) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            &open_req_str,
            "--emit-plaintext-digest",
            "--emit-plaintext-digest",
            &env_str,
        ],
        b"",
        &mut env_ctx,
    );
    assert_eq!(code, MunioExitCode::UsageError);

    // Wrong receiver fails closed.
    let bad_open_req = open_req.replace("receiver-1", "wrong-receiver");
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            "-",
            &env_str,
        ],
        bad_open_req.as_bytes(),
        &mut env_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");

    // Untagged mne2 envelope fails closed BEFORE provider check (`envelope_class_header_invalid`).
    let pub_keys = vec![
        RecipientPublicComponent {
            algorithm: "x25519".to_owned(),
            public_key: pub_x,
        },
        RecipientPublicComponent {
            algorithm: "ml-kem-768".to_owned(),
            public_key: pub_m,
        },
    ];
    let untagged = seal_envelope(
        EnvelopeSuite::Mne2X25519MlKem768,
        "sender-1",
        "receiver-1",
        b"no-unprotected-prefix",
        &pub_keys,
        &kems,
        &aead,
        b"body",
        1024,
    )?;
    let untagged_path = tmp.path().join("untagged.mne2");
    let untagged_str = untagged_path.to_string_lossy().into_owned();
    fs::write(&untagged_path, untagged.encode_canonical_bytes()?)?;

    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            &open_req_str,
            &untagged_str,
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(
        err.contains("envelope_class_header_invalid"),
        "stderr: {err}"
    );

    // Missing providers fails closed on properly tagged envelope.
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            &open_req_str,
            &env_str,
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(
        err.contains("envelope_provider_unavailable"),
        "stderr: {err}"
    );
    Ok(())
}

#[test]
fn self_trust_anchor_delegation_and_security_refusals() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("trust-anchor")?;
    let real_exe = resolve_real_external_executable()?;
    let real_exe_str = real_exe.to_string_lossy().into_owned();

    // 1. Explicit --approver-bin invokes real executable and captures stdout + exit 0
    let mut empty_ctx = SelfExecutionContext::default();
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "trust",
            "anchor",
            "--approver-bin",
            &real_exe_str,
            "--",
            "--version",
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.to_ascii_lowercase().contains("cargo"), "stdout: {out}");

    // 2. Context approver_bin works and forwards non-zero child exit code
    let mut ctx_with_bin = SelfExecutionContext {
        approver_bin: Some(real_exe.clone()),
        ..SelfExecutionContext::default()
    };
    let (code, _, _err) = invoke_ctx(
        &["self", "trust", "anchor", "--definitely-invalid-flag-xyz"],
        b"",
        &mut ctx_with_bin,
    );
    assert_ne!(code, MunioExitCode::Ok);

    // 3. Unqualified binary name refused (zero PATH lookup)
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "trust",
            "anchor",
            "--approver-bin=munio-approve",
            "status",
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(err.contains("approver_binary_path_unqualified"));

    let mut bad_ctx = SelfExecutionContext {
        approver_bin: Some(PathBuf::from("munio-approve")),
        ..SelfExecutionContext::default()
    };
    let (code, _, err) = invoke_ctx(&["self", "trust", "anchor", "status"], b"", &mut bad_ctx);
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(err.contains("approver_binary_path_unqualified"));

    // 4. Missing path -> NotFound
    let missing_bin = tmp.path().join("no-such-approver");
    let missing_str = missing_bin.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &["self", "trust", "anchor", "--approver-bin", &missing_str],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::NotFound, "stderr: {err}");
    assert!(err.contains("approver_binary_not_found"));

    // 5. Directory -> PolicyRefused
    let dir_str = tmp.path().to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &["self", "trust", "anchor", "--approver-bin", &dir_str],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(err.contains("approver_binary_not_regular_file"));

    // 6. Self-executable -> PolicyRefused
    let self_exe = std::env::current_exe()?;
    let self_exe_str = self_exe.to_string_lossy().into_owned();
    let (code, _, err) = invoke_ctx(
        &["self", "trust", "anchor", "--approver-bin", &self_exe_str],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(err.contains("approver_binary_self_exec_refused"));

    // 7. Unix: symlink and non-executable regular file both fail closed (zero chmod needed)
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("link-approver");
        std::os::unix::fs::symlink(&real_exe, &link_path)?;
        let link_str = link_path.to_string_lossy().into_owned();
        let (code, _, err) = invoke_ctx(
            &["self", "trust", "anchor", "--approver-bin", &link_str],
            b"",
            &mut empty_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
        assert!(err.contains("approver_binary_symlink_refused"));

        let non_exec = tmp.path().join("non-exec-file");
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&non_exec)?;
            f.write_all(b"not executable")?;
        }
        let non_exec_str = non_exec.to_string_lossy().into_owned();
        let (code, _, err) = invoke_ctx(
            &["self", "trust", "anchor", "--approver-bin", &non_exec_str],
            b"",
            &mut empty_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
        assert!(err.contains("approver_binary_not_executable"));
    }

    // 8. Duplicate --approver-bin -> UsageError
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "trust",
            "anchor",
            "--approver-bin",
            &real_exe_str,
            "--approver-bin",
            &real_exe_str,
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::UsageError, "stderr: {err}");
    Ok(())
}

#[test]
fn self_trust_restore_check_admits_authenticated_and_fails_closed_otherwise()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("restore-check")?;
    let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
    let other_tenant_str = "0193a8b2-7c4d-7e01-8a9b-fedcba987654";
    let tenant_id = TenantId::parse(tenant_str)?;
    let digest = try_sha512(b"checkpoint-epoch-3")?;
    let digest_hex = digest.to_hex();
    let other_digest_hex = try_sha512(b"other-digest")?.to_hex();

    // Missing --floor-dir fails with NotFound without creating the directory.
    let missing_dir = tmp.path().join("does-not-exist");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let mut empty_ctx = SelfExecutionContext::default();
    let (code, _, err) = invoke_ctx(
        &[
            "self",
            "trust",
            "restore-check",
            "--floor-dir",
            &missing_str,
            "--tenant",
            tenant_str,
            "--backup-epoch",
            "3",
            "--backup-digest",
            &digest_hex,
        ],
        b"",
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::NotFound, "stderr: {err}");
    assert!(!missing_dir.exists());

    // Create a real floor store directory (owner-only via LocalFloorStore::open).
    let floor_dir = tmp.path().join("floors");
    let _store = LocalFloorStore::open(&floor_dir)?;
    let floor_str = floor_dir.to_string_lossy().into_owned();

    // Unauthenticated missing/stale/unverifiable states fail closed with PolicyRefused.
    for state in ["missing", "stale", "unverifiable"] {
        let (code, out, err) = invoke_ctx(
            &[
                "self",
                "trust",
                "restore-check",
                "--floor-dir",
                &floor_str,
                "--tenant",
                tenant_str,
                "--backup-epoch",
                "3",
                "--backup-digest",
                &digest_hex,
                "--anchor-state",
                state,
            ],
            b"",
            &mut empty_ctx,
        );
        assert_eq!(
            code,
            MunioExitCode::PolicyRefused,
            "state={state} stderr={err}"
        );
        assert!(out.contains(r#""authenticated_anchor_present":false"#));
        assert!(out.contains(&format!(r#""anchor_state":"{state}""#)));
        assert!(out.contains(r#""recovery_required":true"#));
    }

    // Authenticated restore anchor read admits exact epoch + digest match.
    let asserted_cp = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
        tenant_id,
        epoch: 3,
        state_digest: digest,
    })?;
    let asserted_anchor = AssertedRestoreAnchorRead::asserted_verified(asserted_cp, None);
    let mut auth_ctx = SelfExecutionContext {
        restore_anchor_read: Some(&asserted_anchor),
        ..SelfExecutionContext::default()
    };
    let (code, out, err) = invoke_ctx(
        &[
            "self",
            "trust",
            "restore-check",
            "--floor-dir",
            &floor_str,
            "--tenant",
            tenant_str,
            "--backup-epoch",
            "3",
            "--backup-digest",
            &digest_hex,
        ],
        b"",
        &mut auth_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""authenticated_anchor_present":true"#));
    assert!(out.contains(r#""anchor_state":"asserted_fresh_verified""#));
    assert!(out.contains(r#""decision":"admit""#));
    assert!(out.contains(r#""recovery_required":false"#));

    // Combining injected anchor read + --anchor-state fails with UsageError.
    let (code, _, _) = invoke_ctx(
        &[
            "self",
            "trust",
            "restore-check",
            "--floor-dir",
            &floor_str,
            "--tenant",
            tenant_str,
            "--backup-epoch",
            "3",
            "--backup-digest",
            &digest_hex,
            "--anchor-state",
            "missing",
        ],
        b"",
        &mut auth_ctx,
    );
    assert_eq!(code, MunioExitCode::UsageError);

    // Digest mismatch, cross-tenant backup, and behind-anchor epoch fail closed.
    for extra in [
        vec![
            "--backup-digest",
            other_digest_hex.as_str(),
            "--backup-epoch",
            "3",
        ],
        vec![
            "--backup-digest",
            digest_hex.as_str(),
            "--backup-epoch",
            "2",
        ],
        vec![
            "--backup-digest",
            digest_hex.as_str(),
            "--backup-epoch",
            "3",
            "--backup-tenant",
            other_tenant_str,
        ],
    ] {
        let mut args = vec![
            "self",
            "trust",
            "restore-check",
            "--floor-dir",
            &floor_str,
            "--tenant",
            tenant_str,
        ];
        args.extend(extra);
        let (code, out, err) = invoke_ctx(&args, b"", &mut auth_ctx);
        assert_eq!(
            code,
            MunioExitCode::PolicyRefused,
            "args={args:?} stderr={err}"
        );
        assert!(out.contains(r#""recovery_required":true"#));
    }

    #[cfg(unix)]
    {
        let link_floor = tmp.path().join("floors-link");
        std::os::unix::fs::symlink(&floor_dir, &link_floor)?;
        let link_str = link_floor.to_string_lossy().into_owned();
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "trust",
                "restore-check",
                "--floor-dir",
                &link_str,
                "--tenant",
                tenant_str,
                "--backup-epoch",
                "3",
                "--backup-digest",
                &digest_hex,
            ],
            b"",
            &mut auth_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
        assert!(err.contains("symlink_directory_refused"));
    }

    Ok(())
}

#[test]
fn self_evidence_verify_with_injected_verifier_and_context_debug_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let dig1 = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dig2 = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let v02_compliance = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-auth-1","tenant_id":"tenant-1","authority":{{"source":"self","executed_via":"self-local","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{dig1}"}},"subject":{{"kind":"asset","id":"asset-1"}},"profile":"compliance-assessment","observation":{{"method":"local","collected_at":"2026-12-01T00:00:00Z"}},"policy_revision_digest":"{dig2}","check":{{"check_id":"c1","pack_id":"p1","pack_version":"1.0"}},"mappings":[],"result":{{"status":"pass","status_id":1}}}}"#
    );

    let accept = AcceptEvidenceVerifier;
    let mut ok_ctx = SelfExecutionContext {
        evidence_verifier: Some(&accept),
        ..SelfExecutionContext::default()
    };
    let dbg_str = format!("{ok_ctx:?}");
    assert!(dbg_str.contains("has_evidence_verifier: true"));
    assert!(dbg_str.contains("has_signature_signer: false"));

    let (code, out, err) = invoke_ctx(
        &["self", "evidence", "verify", "--ocsf", "-"],
        v02_compliance.as_bytes(),
        &mut ok_ctx,
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"authenticated""#));
    assert!(out.contains(r#""authenticated":true"#));
    assert!(out.contains(r#""signature_verification":"authenticated""#));
    assert!(out.contains(r#""class_uid":2003"#));

    let reject = RejectEvidenceVerifier;
    let mut bad_ctx = SelfExecutionContext {
        evidence_verifier: Some(&reject),
        ..SelfExecutionContext::default()
    };
    let (code, out, err) = invoke_ctx(
        &["self", "evidence", "verify", "-"],
        v02_compliance.as_bytes(),
        &mut bad_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(out.is_empty());

    // DynFreshnessAnchorError preserves kind and display cleanly.
    let anchor_err =
        DynFreshnessAnchorError::new(FreshnessAnchorErrorKind::Conflict, "conflict detail");
    assert_eq!(anchor_err.kind(), FreshnessAnchorErrorKind::Conflict);
    assert_eq!(anchor_err.to_string(), "conflict detail");
    let anchor_impl = MemAnchor::default();
    let tid = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
    assert_eq!(DynFreshnessAnchor::latest_anchor(&anchor_impl, &tid)?, None);

    Ok(())
}

#[test]
fn self_bundle_and_trust_usage_validation_and_symlink_output_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    let mut empty_ctx = SelfExecutionContext::default();

    for bad_args in [
        &["self", "bundle"][..],
        &["self", "bundle", "bogus"][..],
        &["self", "bundle", "export"][..],
        &["self", "bundle", "export", "--out", "x"][..],
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--from-store",
            "d",
            "--out",
            "x",
        ][..],
        &[
            "self",
            "bundle",
            "export",
            "--from-store",
            "d",
            "--out",
            "x",
        ][..],
        &["self", "bundle", "export", "--bundle-id", "b", "--out", "x"][..],
        &["self", "bundle", "verify"][..],
        &["self", "bundle", "verify", "--policy", "-", "-"][..],
        &["self", "bundle", "import"][..],
        &[
            "self",
            "bundle",
            "import",
            "--repo-dir",
            "d",
            "--policy",
            "-",
            "-",
        ][..],
        &["self", "bundle", "envelope-seal"][..],
        &["self", "bundle", "envelope-open"][..],
        &["self", "bundle", "envelope-open", "--request", "-", "-"][..],
        &["self", "trust"][..],
        &["self", "trust", "bogus"][..],
        &["self", "trust", "restore-check"][..],
        &[
            "self",
            "trust",
            "restore-check",
            "--floor-dir",
            "d",
            "--tenant",
            "not-a-uuid",
            "--backup-epoch",
            "1",
            "--backup-digest",
            "00",
        ][..],
    ] {
        let (code, _, err) = invoke_ctx(bad_args, b"", &mut empty_ctx);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "args={bad_args:?} stderr={err}"
        );
    }

    // Usage output documents `self bundle`, `self trust`, SelfExecutionContext, and updated flags.
    let (code, out, err) = invoke_ctx(&["--help"], b"", &mut empty_ctx);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("self bundle"));
    assert!(out.contains("self trust"));
    assert!(out.contains("SelfExecutionContext"));
    assert!(out.contains("--offline-eval-time"));
    assert!(out.contains("--emit-plaintext-digest"));
    assert!(!out.contains("--now-epoch-secs"));

    // Symlink --out target is refused cleanly without overwriting the symlink destination.
    #[cfg(unix)]
    {
        let tmp = TempDir::new("usage-errors")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let sig = DeterministicTestSig;
        let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let (root, signers) = build_role_keys(suite, 1, 1, "sym");
        let req = build_export_request_json(
            "bundle-sym",
            "policy-bundle",
            "ephemeral-transit",
            tenant_str,
            0,
            &[&root],
            1,
            1,
            1,
            2_000_000_000,
            vec![make_plan_object_json(tenant_str, "plan-sym")],
            &signers,
        )?;
        let real_target = tmp.path().join("victim.txt");
        fs::write(&real_target, b"untouched")?;
        let sym_out = tmp.path().join("out-link.mnb1");
        std::os::unix::fs::symlink(&real_target, &sym_out)?;
        let sym_str = sym_out.to_string_lossy().into_owned();
        let mut export_ctx = SelfExecutionContext {
            signature_signer: Some(&sig),
            signature_verifier: Some(&sig),
            ..SelfExecutionContext::default()
        };
        let (code, _, err) = invoke_ctx(
            &[
                "self",
                "bundle",
                "export",
                "--request",
                "-",
                "--out",
                &sym_str,
            ],
            req.as_bytes(),
            &mut export_ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
        assert!(err.contains("symlink_output_refused"));
        assert_eq!(fs::read(&real_target)?, b"untouched");
    }

    Ok(())
}

#[test]
fn secret_bearing_bundle_and_envelope_inputs_are_scrubbed_on_error_and_success()
-> Result<(), Box<dyn std::error::Error>> {
    use munio_custody::secret::{reset_scrub_observer, scrub_observer_stats};

    let tmp = TempDir::new("scrub-verify")?;
    let mut empty_ctx = SelfExecutionContext::default();
    let out_path = tmp.path().join("out.bin");
    let out_str = out_path.to_string_lossy().into_owned();

    // 1. Early JSON parse error on `bundle export` still scrubs input buffer.
    reset_scrub_observer();
    let (code, _, _) = invoke_ctx(
        &[
            "self",
            "bundle",
            "export",
            "--request",
            "-",
            "--out",
            &out_str,
        ],
        br#"{"secret_key_b64":"c2VjcmV0LW1hdGVyaWFs""#,
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    let (calls, bytes) = scrub_observer_stats();
    assert!(calls >= 1 && bytes >= 32, "calls={calls} bytes={bytes}");

    // 2. Non-object JSON on `envelope-open` scrubs both raw input and parsed AST strings.
    reset_scrub_observer();
    let dummy_env = tmp.path().join("dummy.mne2");
    fs::write(&dummy_env, b"dummy")?;
    let dummy_env_str = dummy_env.to_string_lossy().into_owned();
    let (code, _, _) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-open",
            "--request",
            "-",
            &dummy_env_str,
        ],
        br#"["secret-array-value-must-be-scrubbed"]"#,
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    let (calls, bytes) = scrub_observer_stats();
    assert!(calls >= 2 && bytes >= 64, "calls={calls} bytes={bytes}");

    // 3. Valid JSON object failing downstream on `envelope-seal` scrubs both raw bytes and AST strings.
    reset_scrub_observer();
    let (code, _, _) = invoke_ctx(
        &[
            "self",
            "bundle",
            "envelope-seal",
            "--request",
            "-",
            "--out",
            &out_str,
        ],
        br#"{"sender_id":"s","receiver_id":"r","chunk_size":1024,"origin":{"kind":"clear-u64","value":1},"recipient_keys":[]}"#,
        &mut empty_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused);
    let (calls, bytes) = scrub_observer_stats();
    assert!(calls >= 2 && bytes >= 100, "calls={calls} bytes={bytes}");

    Ok(())
}
