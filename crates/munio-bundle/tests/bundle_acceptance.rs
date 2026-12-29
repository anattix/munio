//! End-to-end acceptance tests for `munio-bundle`:
//! - Deterministic `MNB-1` export -> verify-before-plan import -> lossless re-export round-trip
//! - Contiguous TUF root rotation (`N -> N+1` and multi-hop `1 -> 2 -> 3`), threshold signing,
//!   monotonicity, bounded clock skew, and `munio-kernel` trust-floor enforcement
//! - Strict verify-before-plan zero-staging invariant across every rejection path
//! - Atomic `stage -> fsync -> commit` / `abort` sink transaction semantics
//! - Cross-tenant signed adoption ceremony with provenance preservation and zero execution authority
//! - Production protected-payload stop-gate (`LIM-PROTECTED-CLASS-HQC`) enforcement
//! - Authenticated embedded `EvidenceRecord` verification via `munio-evidence`
//! - Exhaustive `BundleLimits` enforcement across export, import, and round-trip comparison

use std::collections::BTreeMap;

use munio_bundle::error::BundleError;
use munio_bundle::import::{
    AdoptionAuthorityKeySet, BundleImportSink, DEFAULT_CLOCK_SKEW_SECS, ForeignTenantAdoption,
    ImportPolicy, MAX_CLOCK_SKEW_SECS, PinnedTrustRoot, StagedBundlePayload, TenantProvenance,
    encode_adoption_signing_subject, verify_and_import_bundle,
};
use munio_bundle::limits::BundleLimits;
use munio_bundle::manifest::{
    ArtifactClass, BundleManifest, BundleRole, DetachedSignatureFile, EntryContentKind,
    MNB1_BUNDLE_FORMAT, MNB1_SCHEMA_VERSION, ManifestEntry, ObjectDigestAlgorithm,
    SealedBundleProjection, TargetFileDigest, TufKeySpec, TufRoleSpec, TufRootMetadata,
    TufSnapshotMetadata, TufTargetsMetadata, TufTimestampMetadata,
};
use munio_bundle::roundtrip::{
    CommittedBundleRecord, ExportObject, ExportRequest, RoleSigningKey, compare_round_trip,
    export_bundle, reexport_committed_bundle,
};
use munio_bundle::ustar::{ArchiveEntry, read_mnb1_archive, write_mnb1_archive};
use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{self, JsonValue};
use munio_contracts::ports::FloorCheckpoint;
use munio_contracts::protection::{MNE3_SUITE_ID, PayloadClass};
use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_parts};
use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite, StopGateLimitation};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::protection::ProtectedSealError;
use munio_custody::secret::SecretVec;
use munio_custody::sign::{
    CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
};
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
};
use munio_kernel::KernelError;

const NOW_EPOCH: u64 = 1_750_000_000;
const EXPIRES_EPOCH: u64 = NOW_EPOCH + 86_400;

struct DeterministicTestCrypto;

impl DeterministicTestCrypto {
    fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
        try_sha512_parts(&[
            b"munio-bundle-test-pk\0",
            algorithm.as_bytes(),
            b"\0",
            secret_key,
        ])
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_default()
    }

    fn compute_sig(
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Vec<u8> {
        let ctx = context.unwrap_or(b"");
        try_sha512_parts(&[
            b"munio-bundle-test-sig\0",
            algorithm.as_bytes(),
            b"\0",
            public_key,
            b"\0",
            ctx,
            b"\0",
            message,
        ])
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_default()
    }
}

impl SignatureSigner for DeterministicTestCrypto {
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CustodySignError> {
        let pk = Self::derive_pk(algorithm, secret_key);
        Ok(Self::compute_sig(algorithm, &pk, message, context))
    }
}

impl SignatureVerifier for DeterministicTestCrypto {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::compute_sig(algorithm, public_key, message, context) == signature
    }
}

struct TestEvidenceVerifier {
    accept: bool,
}

impl EvidenceSignatureVerifier for TestEvidenceVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        _signing_payload: &[u8],
        _signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        if self.accept {
            Ok(())
        } else {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedStagedPayload {
    manifest: BundleManifest,
    manifest_bytes: Vec<u8>,
    manifest_sha512: Sha512Digest,
    active_root: TufRootMetadata,
    active_root_bytes: Vec<u8>,
    objects: BTreeMap<String, Vec<u8>>,
    provenance: TenantProvenance,
    record: CommittedBundleRecord,
}

impl OwnedStagedPayload {
    fn from_borrowed(payload: &StagedBundlePayload<'_>) -> Self {
        Self {
            manifest: payload.manifest.clone(),
            manifest_bytes: payload.manifest_bytes.to_vec(),
            manifest_sha512: payload.manifest_sha512,
            active_root: payload.active_root.clone(),
            active_root_bytes: payload.active_root_bytes.to_vec(),
            objects: payload
                .objects
                .iter()
                .map(|(k, v)| (k.clone(), (*v).to_vec()))
                .collect(),
            provenance: payload.provenance.clone(),
            record: CommittedBundleRecord::from_staged_payload(payload),
        }
    }
}

#[derive(Default)]
struct RecordingSink {
    stage_calls: usize,
    fsync_calls: usize,
    commit_calls: usize,
    abort_calls: usize,
    fail_stage: Option<&'static str>,
    fail_fsync: Option<&'static str>,
    fail_commit: Option<&'static str>,
    committed: Option<OwnedStagedPayload>,
    staged_pending: Option<OwnedStagedPayload>,
}

impl BundleImportSink for RecordingSink {
    type StagedToken = usize;

    fn stage_bundle(
        &mut self,
        payload: &StagedBundlePayload<'_>,
    ) -> Result<Self::StagedToken, &'static str> {
        self.stage_calls += 1;
        if let Some(err) = self.fail_stage {
            return Err(err);
        }
        self.staged_pending = Some(OwnedStagedPayload::from_borrowed(payload));
        Ok(self.stage_calls)
    }

    fn fsync_staged(&mut self, _token: &Self::StagedToken) -> Result<(), &'static str> {
        self.fsync_calls += 1;
        if let Some(err) = self.fail_fsync {
            return Err(err);
        }
        Ok(())
    }

    fn commit_staged(
        &mut self,
        token: Self::StagedToken,
    ) -> Result<(), (&'static str, Self::StagedToken)> {
        self.commit_calls += 1;
        if let Some(err) = self.fail_commit {
            return Err((err, token));
        }
        self.committed = self.staged_pending.take();
        Ok(())
    }

    fn abort_staged(&mut self, _token: Self::StagedToken) {
        self.abort_calls += 1;
        self.staged_pending = None;
    }
}

fn make_keypair(
    key_id: &str,
    suite: SignatureSuite,
    seed: &str,
) -> (TufKeySpec, Vec<SigningComponentKey>) {
    let mut trusted = Vec::new();
    let mut signing = Vec::new();
    for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
        let comp_id = format!("{key_id}-c{idx}");
        let sk = format!("secret-{seed}-{alg}-{idx}").into_bytes();
        let pk = DeterministicTestCrypto::derive_pk(alg, &sk);
        trusted.push(TrustedComponentKey {
            algorithm: alg.to_owned(),
            key_id: comp_id.clone(),
            public_key: pk,
        });
        signing.push(SigningComponentKey {
            algorithm: alg.to_owned(),
            key_id: comp_id,
            secret_key: SecretVec::new(sk),
        });
    }
    (
        TufKeySpec {
            suite,
            components: trusted,
        },
        signing,
    )
}

fn tenant(id: &str) -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(id)?)
}

struct TestBundleFixture {
    root: TufRootMetadata,
    root_sha512: Sha512Digest,
    signers: Vec<RoleSigningKey>,
}

fn build_fixture(
    artifact_class: ArtifactClass,
    root_version: u64,
    trust_floor_epoch: u64,
    revocation_epoch: u64,
    seed_suffix: &str,
) -> Result<TestBundleFixture, Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let mut keys = BTreeMap::new();
    let mut roles = BTreeMap::new();
    let mut signers = Vec::new();

    for role in BundleRole::ALL {
        let key_id = format!("{}-k1-{seed_suffix}", role.as_str());
        let (spec, sk) = make_keypair(&key_id, suite, &format!("{key_id}-seed"));
        keys.insert(key_id.clone(), spec);
        roles.insert(
            role,
            TufRoleSpec {
                threshold: 1,
                key_ids: vec![key_id.clone()],
            },
        );
        signers.push(RoleSigningKey {
            role,
            key_id,
            suite,
            signing_keys: sk,
            exception_ref: None,
            assurance_label: None,
        });
    }

    let root = TufRootMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: root_version,
        artifact_class,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        trust_floor_epoch,
        revocation_epoch,
        keys,
        roles,
        critical_extensions: Vec::new(),
    };
    let root_bytes = root.to_mcj1_bytes()?;
    let root_sha512 = try_sha512(&root_bytes)?;
    Ok(TestBundleFixture {
        root,
        root_sha512,
        signers,
    })
}

fn sample_policy<'a>(
    dest_tenant: TenantId,
    fixture: &TestBundleFixture,
    verifier: &'a DeterministicTestCrypto,
) -> ImportPolicy<'a> {
    let mut pinned_roots = BTreeMap::new();
    pinned_roots.insert(
        fixture.root.artifact_class,
        PinnedTrustRoot {
            root: fixture.root.clone(),
            root_sha512: fixture.root_sha512,
            local_floor_checkpoint: None,
            anchor_floor_checkpoint: None,
            last_timestamp_version: 0,
            last_timestamp_sha512: None,
            last_snapshot_version: 0,
            last_snapshot_sha512: None,
            last_targets_version: 0,
            last_targets_sha512: None,
            last_crypto_profile_epoch: 0,
        },
    );
    ImportPolicy {
        destination_tenant_id: dest_tenant,
        pinned_roots,
        limits: BundleLimits::DEFAULT,
        now_epoch_secs: NOW_EPOCH,
        max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        adoption: None,
        adoption_authority_keys: BTreeMap::new(),
        verifier,
        evidence_verifier: None,
        expected_governance_trust_root: None,
        verified_profile_selection: None,
        verified_profile_exceptions: &[],
        expected_crypto_profile: None,
        min_crypto_profile_epoch: 0,
    }
}

fn sign_detached_file(
    role: BundleRole,
    key_id: &str,
    target_path: &str,
    subject_bytes: &[u8],
    suite: SignatureSuite,
    signing_keys: &[SigningComponentKey],
    signer: &dyn SignatureSigner,
) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    let domain = role.expected_domain();
    let env = sign_cosignature_envelope(domain, suite, subject_bytes, signing_keys, signer)?;
    let sig_file = DetachedSignatureFile {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        role,
        key_id: key_id.to_owned(),
        target_path: target_path.to_owned(),
        domain,
        suite,
        subject_sha256: env.subject_sha256,
        subject_sha512: env.subject_sha512,
        components: env.components,
        exception_ref: None,
        assurance_label: None,
        critical_extensions: Vec::new(),
    };
    let sig_path = if role == BundleRole::Root {
        let ver_str = target_path
            .strip_prefix("trust/root/")
            .and_then(|s| s.strip_suffix(".json"))
            .ok_or("root target_path must be trust/root/<version>.json")?;
        format!("signatures/root/{ver_str}/{key_id}.json")
    } else {
        format!("signatures/{}/{key_id}.json", role.as_str())
    };
    Ok((sig_path, sig_file.to_mcj1_bytes()?))
}

fn rewrite_archive<F>(archive: &[u8], mutate: F) -> Result<Vec<u8>, Box<dyn std::error::Error>>
where
    F: FnOnce(&mut BTreeMap<String, Vec<u8>>),
{
    let parsed = read_mnb1_archive(archive, BundleLimits::DEFAULT)?;
    let mut map: BTreeMap<String, Vec<u8>> = parsed
        .into_iter()
        .map(|ArchiveEntry { path, content }| (path, content))
        .collect();
    mutate(&mut map);
    Ok(write_mnb1_archive(
        map.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        BundleLimits::DEFAULT,
    )?)
}

fn sample_evidence_record_bytes() -> Vec<u8> {
    br#"{"schema_version":"0.2","record_id":"rec-bundle-ev-01","tenant_id":"01941000-0000-7000-8000-000000000001","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null,"recovery_generation":1},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"mns3","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444"},"subject":{"kind":"asset","id":"asset-01"},"profile":"inventory-observation","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"inventory_schema_version":"0.2","snapshot_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","result":{"status":"collected"}}"#.to_vec()
}

#[test]
fn deterministic_export_import_reexport_roundtrip_is_bit_identical_and_preserves_extra_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "v1")?;

    let mut manifest_extra = BTreeMap::new();
    manifest_extra.insert(
        "x_custom_annotation".to_owned(),
        JsonValue::String("preserved-losslessly".to_owned()),
    );
    let mut obj_extra = BTreeMap::new();
    obj_extra.insert("x_priority".to_owned(), JsonValue::Int(7));

    let obj1 = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::Object,
        data: br#"{"policy":"baseline","mode":"audit"}"#.to_vec(),
        extra_fields: obj_extra,
    };
    let obj2 = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::Object,
        data: b"binary-blob-\x00\xff\x01\x02".to_vec(),
        extra_fields: BTreeMap::new(),
    };

    let req = ExportRequest {
        bundle_id: "bundle-alpha-001".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![obj1.clone(), obj2.clone()],
        manifest_extra_fields: manifest_extra.clone(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    };

    let exported1 = export_bundle(&req)?;
    let exported2 = export_bundle(&req)?;
    assert_eq!(exported1.archive_bytes, exported2.archive_bytes);
    assert_eq!(exported1.archive_sha512, exported2.archive_sha512);
    assert_eq!(exported1.manifest_sha512, exported2.manifest_sha512);

    // Import with trust-floor checkpoint matching epoch 1 and verify exact sink lifecycle.
    let mut policy = sample_policy(t_alpha.clone(), &fixture, &crypto);
    if let Some(pin) = policy.pinned_roots.get_mut(&ArtifactClass::PolicyBundle) {
        let cp = FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: fixture.root_sha512,
        };
        pin.local_floor_checkpoint = Some(cp.clone());
        pin.anchor_floor_checkpoint = Some(cp);
    }

    let mut sink = RecordingSink::default();
    let plan_input = verify_and_import_bundle(&exported1.archive_bytes, &policy, &mut sink)?;
    assert_eq!(sink.stage_calls, 1);
    assert_eq!(sink.fsync_calls, 1);
    assert_eq!(sink.commit_calls, 1);
    assert_eq!(sink.abort_calls, 0);
    const { assert!(!munio_bundle::import::VerifiedImportPlanInput::AUTO_APPLY_PERMITTED) };
    const { assert!(munio_bundle::import::VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT == 0) };
    assert_eq!(plan_input.verified_evidence_count(), 0);
    assert_eq!(plan_input.verified_object_digests().len(), 2);
    assert_eq!(plan_input.timestamp_version(), 1);
    assert_eq!(plan_input.snapshot_version(), 1);
    assert_eq!(plan_input.targets_version(), 1);
    assert_eq!(
        *plan_input.provenance(),
        TenantProvenance::Native {
            tenant_id: t_alpha.clone()
        }
    );
    assert_eq!(plan_input.manifest().extra_fields, manifest_extra);

    // Re-export from staged payload and confirm bit-for-bit lossless round-trip.
    let staged = sink
        .committed
        .as_ref()
        .ok_or("expected committed staged payload")?;
    let mut reexport_objects = Vec::new();
    for entry in &staged.manifest.entries {
        if entry.content_kind == EntryContentKind::TrustRoot {
            continue;
        }
        let alg = ObjectDigestAlgorithm::Sha256;
        let bytes = staged
            .objects
            .get(&entry.path)
            .ok_or("missing staged object")?
            .clone();
        reexport_objects.push(ExportObject {
            algorithm: alg,
            content_kind: entry.content_kind,
            data: bytes,
            extra_fields: entry.extra_fields.clone(),
        });
    }
    let reexport_req = ExportRequest {
        bundle_id: staged.manifest.bundle_id.clone(),
        artifact_class: staged.manifest.artifact_class,
        tenant_id: staged.manifest.tenant_id.clone(),
        created_at_epoch_secs: staged.manifest.created_at_epoch_secs,
        crypto_profile: staged.manifest.crypto_profile,
        crypto_profile_epoch: staged.manifest.crypto_profile_epoch,
        crypto_selection_ref: staged.manifest.crypto_selection_ref,
        payload_class: staged.manifest.payload_class,
        root_chain: vec![staged.active_root.clone()],
        timestamp_version: plan_input.timestamp_version(),
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: plan_input.snapshot_version(),
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: plan_input.targets_version(),
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: reexport_objects,
        manifest_extra_fields: staged.manifest.extra_fields.clone(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    };
    let reexported = export_bundle(&reexport_req)?;
    let report = compare_round_trip(
        &exported1.archive_bytes,
        &reexported.archive_bytes,
        &BundleLimits::DEFAULT,
    )?;
    assert!(report.archive_bytes_identical);
    assert_eq!(report.object_count, 2);
    assert_eq!(report.manifest_sha512, exported1.manifest_sha512);
    assert_eq!(report.reexported_archive_sha512, exported1.archive_sha512);
    Ok(())
}

#[test]
fn tuf_root_rotation_cross_signing_multistep_and_trust_floor_enforcement()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    // Root 1 -> Root 2 single-step rotation via export_bundle with trust_floor_epoch 1 -> 2.
    let fix1 = build_fixture(ArtifactClass::TrustUpdate, 1, 1, 1, "r1")?;
    let fix2 = build_fixture(ArtifactClass::TrustUpdate, 2, 2, 2, "r2")?;

    let mut combined_signers = Vec::new();
    // Root 1 signs trust/root/2.json (old root threshold) + Root 2 signs trust/root/2.json (new root threshold).
    let clone_sk = |ks: &[SigningComponentKey]| -> Vec<SigningComponentKey> {
        ks.iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect()
    };
    for s in &fix1.signers {
        if s.role == BundleRole::Root {
            combined_signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: clone_sk(&s.signing_keys),
                exception_ref: s.exception_ref,
                assurance_label: s.assurance_label,
            });
        }
    }
    for s in &fix2.signers {
        combined_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: clone_sk(&s.signing_keys),
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        });
    }

    let req = ExportRequest {
        bundle_id: "rotation-1-to-2".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix1.root.clone(), fix2.root.clone()],
        timestamp_version: 2,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 2,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 2,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"rotated-payload".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &combined_signers,
        signer: &crypto,
        verifier: &crypto,
    };
    let rotated = export_bundle(&req)?;

    let mut policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    if let Some(pin) = policy.pinned_roots.get_mut(&ArtifactClass::TrustUpdate) {
        pin.local_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: fix1.root_sha512,
        });
        pin.anchor_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 2,
            state_digest: fix2.root_sha512,
        });
    }

    let mut sink = RecordingSink::default();
    let res = verify_and_import_bundle(&rotated.archive_bytes, &policy, &mut sink)?;
    assert_eq!(res.active_root().version, 2);
    assert_eq!(res.active_root().trust_floor_epoch, 2);
    assert_eq!(sink.commit_calls, 1);

    // Missing old-root signature must fail cross-signing with zero staging.
    let no_old_sig = rewrite_archive(&rotated.archive_bytes, |map| {
        map.remove("signatures/root/2/root-k1-r1.json");
    })?;
    let mut bad_sink = RecordingSink::default();
    assert!(matches!(
        verify_and_import_bundle(&no_old_sig, &policy, &mut bad_sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Missing new-root signature must fail cross-signing with zero staging.
    let no_new_sig = rewrite_archive(&rotated.archive_bytes, |map| {
        map.remove("signatures/root/2/root-k1-r2.json");
    })?;
    assert!(matches!(
        verify_and_import_bundle(&no_new_sig, &policy, &mut bad_sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Anchor ahead of final active root (without rotation) must be rejected fail-closed!
    let fix1_bundle = export_bundle(&ExportRequest {
        bundle_id: "stale-floor-check".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix1.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: Vec::new(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix1.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    assert!(matches!(
        verify_and_import_bundle(&fix1_bundle.archive_bytes, &policy, &mut bad_sink),
        Err(BundleError::TrustFloor(KernelError::AnchorEpochAhead {
            anchor: 2,
            candidate: 1
        }))
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Same-epoch anchor digest mismatch (split-view root) must be rejected fail-closed!
    let mut split_policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    if let Some(pin) = split_policy
        .pinned_roots
        .get_mut(&ArtifactClass::TrustUpdate)
    {
        pin.anchor_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: try_sha512(b"different-root-digest")?,
        });
    }
    assert!(matches!(
        verify_and_import_bundle(&fix1_bundle.archive_bytes, &split_policy, &mut bad_sink),
        Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch))
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Local floor ahead of final active root must fail with TrustFloorDowngrade!
    let mut local_ahead_policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    if let Some(pin) = local_ahead_policy
        .pinned_roots
        .get_mut(&ArtifactClass::TrustUpdate)
    {
        pin.local_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 2,
            state_digest: fix2.root_sha512,
        });
    }
    assert!(matches!(
        verify_and_import_bundle(
            &fix1_bundle.archive_bytes,
            &local_ahead_policy,
            &mut bad_sink
        ),
        Err(BundleError::TrustFloor(KernelError::TrustFloorDowngrade {
            current: 2,
            candidate: 1
        }))
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Local floor same-epoch digest mismatch must fail with TrustChainInvalid!
    let mut local_split_policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    if let Some(pin) = local_split_policy
        .pinned_roots
        .get_mut(&ArtifactClass::TrustUpdate)
    {
        pin.local_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: try_sha512(b"forked-local-root")?,
        });
    }
    assert!(matches!(
        verify_and_import_bundle(
            &fix1_bundle.archive_bytes,
            &local_split_policy,
            &mut bad_sink
        ),
        Err(BundleError::TrustChainInvalid { .. })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Pinned root_sha512 corrupted out-of-band is rejected unconditionally.
    let mut bad_pin_policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    if let Some(pin) = bad_pin_policy
        .pinned_roots
        .get_mut(&ArtifactClass::TrustUpdate)
    {
        pin.root_sha512 = try_sha512(b"corrupted-pin")?;
    }
    assert!(matches!(
        verify_and_import_bundle(&fix1_bundle.archive_bytes, &bad_pin_policy, &mut bad_sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // export_bundle supports multi-hop 1 -> 2 -> 3 root chains with versioned root signatures
    // and the resulting archive imports cleanly whether the client is pinned at v1, v2, or v3!
    let fix3 = build_fixture(ArtifactClass::TrustUpdate, 3, 3, 3, "r3")?;
    let mut multihop_signers: Vec<RoleSigningKey> = Vec::new();
    for fix_prev in [&fix1, &fix2] {
        for s in &fix_prev.signers {
            if s.role == BundleRole::Root {
                multihop_signers.push(RoleSigningKey {
                    role: s.role,
                    key_id: s.key_id.clone(),
                    suite: s.suite,
                    signing_keys: s
                        .signing_keys
                        .iter()
                        .map(|k| SigningComponentKey {
                            algorithm: k.algorithm.clone(),
                            key_id: k.key_id.clone(),
                            secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                        })
                        .collect(),
                    exception_ref: None,
                    assurance_label: None,
                });
            }
        }
    }
    for s in &fix3.signers {
        multihop_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: s
                .signing_keys
                .iter()
                .map(|k| SigningComponentKey {
                    algorithm: k.algorithm.clone(),
                    key_id: k.key_id.clone(),
                    secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                })
                .collect(),
            exception_ref: None,
            assurance_label: None,
        });
    }
    let multihop_exported = export_bundle(&ExportRequest {
        bundle_id: "multihop-export-1-2-3".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix1.root.clone(), fix2.root.clone(), fix3.root.clone()],
        timestamp_version: 3,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 3,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 3,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: Vec::new(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &multihop_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    for pinned_fix in [&fix1, &fix2, &fix3] {
        let mut mh_policy = sample_policy(t_alpha.clone(), pinned_fix, &crypto);
        if let Some(pin) = mh_policy.pinned_roots.get_mut(&ArtifactClass::TrustUpdate) {
            pin.local_floor_checkpoint = Some(FloorCheckpoint {
                tenant_id: t_alpha.clone(),
                epoch: pinned_fix.root.trust_floor_epoch,
                state_digest: pinned_fix.root_sha512,
            });
        }
        let mut mh_sink = RecordingSink::default();
        let mh_res =
            verify_and_import_bundle(&multihop_exported.archive_bytes, &mh_policy, &mut mh_sink)?;
        assert_eq!(mh_res.active_root().version, 3);
        assert_eq!(mh_res.active_root().trust_floor_epoch, 3);
        assert_eq!(mh_sink.commit_calls, 1);
    }

    // Multi-hop 1 -> 2 -> 3 rotation with distinct key IDs is verified end-to-end by importer!
    let (rk1_spec, rk1_sk) = make_keypair("root-v1", suite, "ms-r1");
    let (rk2a_spec, rk2a_sk) = make_keypair("root-v2a", suite, "ms-r2a");
    let (rk2b_spec, rk2b_sk) = make_keypair("root-v2b", suite, "ms-r2b");
    let (rk3_spec, rk3_sk) = make_keypair("root-v3", suite, "ms-r3");
    let (ts_spec, ts_sk) = make_keypair("ts-v3", suite, "ms-ts");
    let (sn_spec, sn_sk) = make_keypair("sn-v3", suite, "ms-sn");
    let (tg_spec, tg_sk) = make_keypair("tg-v3", suite, "ms-tg");
    let (mf_spec, mf_sk) = make_keypair("mf-v3", suite, "ms-mf");

    let make_ms_root =
        |version: u64, floor: u64, root_keys: Vec<(&str, TufKeySpec)>| -> TufRootMetadata {
            let mut keys = BTreeMap::new();
            let mut rk_ids = Vec::new();
            for (id, spec) in root_keys {
                rk_ids.push(id.to_owned());
                keys.insert(id.to_owned(), spec);
            }
            keys.insert("ts-v3".to_owned(), ts_spec.clone());
            keys.insert("sn-v3".to_owned(), sn_spec.clone());
            keys.insert("tg-v3".to_owned(), tg_spec.clone());
            keys.insert("mf-v3".to_owned(), mf_spec.clone());
            let mut roles = BTreeMap::new();
            roles.insert(
                BundleRole::Root,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: rk_ids,
                },
            );
            roles.insert(
                BundleRole::Timestamp,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["ts-v3".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Snapshot,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["sn-v3".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Targets,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["tg-v3".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Manifest,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["mf-v3".to_owned()],
                },
            );
            TufRootMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version,
                artifact_class: ArtifactClass::TrustUpdate,
                expires_at_epoch_secs: EXPIRES_EPOCH,
                trust_floor_epoch: floor,
                revocation_epoch: floor,
                keys,
                roles,
                critical_extensions: Vec::new(),
            }
        };

    let ms_r1 = make_ms_root(1, 1, vec![("root-v1", rk1_spec)]);
    let ms_r2 = make_ms_root(2, 2, vec![("root-v2a", rk2a_spec), ("root-v2b", rk2b_spec)]);
    let ms_r3 = make_ms_root(3, 3, vec![("root-v3", rk3_spec)]);
    let ms_r1_bytes = ms_r1.to_mcj1_bytes()?;
    let ms_r2_bytes = ms_r2.to_mcj1_bytes()?;
    let ms_r3_bytes = ms_r3.to_mcj1_bytes()?;

    let mut ms_entries = BTreeMap::new();
    for (ver, bytes) in [(1, &ms_r1_bytes), (2, &ms_r2_bytes), (3, &ms_r3_bytes)] {
        let p = format!("trust/root/{ver}.json");
        ms_entries.insert(p, bytes.clone());
    }
    let manifest_entries: Vec<ManifestEntry> = ms_entries
        .iter()
        .map(|(p, b)| {
            Ok::<_, Box<dyn std::error::Error>>(ManifestEntry {
                path: p.clone(),
                size: b.len() as u64,
                sha256: try_sha256(b)?,
                sha512: try_sha512(b)?,
                content_kind: EntryContentKind::TrustRoot,
                extra_fields: BTreeMap::new(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ms_manifest = BundleManifest {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
        bundle_id: "multihop-1-2-3".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        sealed_projection: None,
        entries: manifest_entries,
        critical_extensions: Vec::new(),
        extra_fields: BTreeMap::new(),
    };
    let ms_manifest_bytes = ms_manifest.to_mcj1_bytes()?;
    ms_entries.insert("manifest.json".to_owned(), ms_manifest_bytes.clone());

    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: ms_manifest_bytes.len() as u64,
            sha256: try_sha256(&ms_manifest_bytes)?,
            sha512: try_sha512(&ms_manifest_bytes)?,
        },
    );
    let ms_targets = TufTargetsMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        targets: targets_map,
        critical_extensions: Vec::new(),
    };
    let ms_targets_bytes = ms_targets.to_mcj1_bytes()?;
    ms_entries.insert("trust/targets.json".to_owned(), ms_targets_bytes.clone());

    let ms_snapshot = TufSnapshotMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_size: ms_targets_bytes.len() as u64,
        targets_sha256: try_sha256(&ms_targets_bytes)?,
        targets_sha512: try_sha512(&ms_targets_bytes)?,
        manifest_size: ms_manifest_bytes.len() as u64,
        manifest_sha256: try_sha256(&ms_manifest_bytes)?,
        manifest_sha512: try_sha512(&ms_manifest_bytes)?,
        critical_extensions: Vec::new(),
    };
    let ms_snapshot_bytes = ms_snapshot.to_mcj1_bytes()?;
    ms_entries.insert("trust/snapshot.json".to_owned(), ms_snapshot_bytes.clone());

    let ms_timestamp = TufTimestampMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_size: ms_snapshot_bytes.len() as u64,
        snapshot_sha256: try_sha256(&ms_snapshot_bytes)?,
        snapshot_sha512: try_sha512(&ms_snapshot_bytes)?,
        critical_extensions: Vec::new(),
    };
    let ms_timestamp_bytes = ms_timestamp.to_mcj1_bytes()?;
    ms_entries.insert(
        "trust/timestamp.json".to_owned(),
        ms_timestamp_bytes.clone(),
    );

    for (role, key_id, target, subj, sk) in [
        (
            BundleRole::Root,
            "root-v1",
            "trust/root/2.json",
            ms_r2_bytes.as_slice(),
            &rk1_sk,
        ),
        (
            BundleRole::Root,
            "root-v2a",
            "trust/root/2.json",
            ms_r2_bytes.as_slice(),
            &rk2a_sk,
        ),
        (
            BundleRole::Root,
            "root-v2b",
            "trust/root/3.json",
            ms_r3_bytes.as_slice(),
            &rk2b_sk,
        ),
        (
            BundleRole::Root,
            "root-v3",
            "trust/root/3.json",
            ms_r3_bytes.as_slice(),
            &rk3_sk,
        ),
        (
            BundleRole::Timestamp,
            "ts-v3",
            "trust/timestamp.json",
            ms_timestamp_bytes.as_slice(),
            &ts_sk,
        ),
        (
            BundleRole::Snapshot,
            "sn-v3",
            "trust/snapshot.json",
            ms_snapshot_bytes.as_slice(),
            &sn_sk,
        ),
        (
            BundleRole::Targets,
            "tg-v3",
            "trust/targets.json",
            ms_targets_bytes.as_slice(),
            &tg_sk,
        ),
        (
            BundleRole::Manifest,
            "mf-v3",
            "manifest.json",
            ms_manifest_bytes.as_slice(),
            &mf_sk,
        ),
    ] {
        let (sp, sb) = sign_detached_file(role, key_id, target, subj, suite, sk, &crypto)?;
        ms_entries.insert(sp, sb);
    }

    let ms_archive = write_mnb1_archive(
        ms_entries.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        BundleLimits::DEFAULT,
    )?;
    let mut ms_pinned = BTreeMap::new();
    ms_pinned.insert(
        ArtifactClass::TrustUpdate,
        PinnedTrustRoot {
            root: ms_r1,
            root_sha512: try_sha512(&ms_r1_bytes)?,
            local_floor_checkpoint: Some(FloorCheckpoint {
                tenant_id: t_alpha.clone(),
                epoch: 1,
                state_digest: try_sha512(&ms_r1_bytes)?,
            }),
            anchor_floor_checkpoint: None,
            last_timestamp_version: 0,
            last_timestamp_sha512: None,
            last_snapshot_version: 0,
            last_snapshot_sha512: None,
            last_targets_version: 0,
            last_targets_sha512: None,
            last_crypto_profile_epoch: 0,
        },
    );
    let ms_policy = ImportPolicy {
        destination_tenant_id: t_alpha,
        pinned_roots: ms_pinned,
        limits: BundleLimits::DEFAULT,
        now_epoch_secs: NOW_EPOCH,
        max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        adoption: None,
        adoption_authority_keys: BTreeMap::new(),
        verifier: &crypto,
        evidence_verifier: None,
        expected_governance_trust_root: None,
        verified_profile_selection: None,
        verified_profile_exceptions: &[],
        expected_crypto_profile: None,
        min_crypto_profile_epoch: 0,
    };
    let mut ms_sink = RecordingSink::default();
    let ms_res = verify_and_import_bundle(&ms_archive, &ms_policy, &mut ms_sink)?;
    assert_eq!(ms_res.active_root().version, 3);
    assert_eq!(ms_res.active_root().trust_floor_epoch, 3);
    assert_eq!(ms_sink.commit_calls, 1);

    Ok(())
}

#[test]
fn verify_before_plan_zero_staging_across_expiry_rollback_tamper_and_sink_abort()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::PackageCatalog, 2, 2, 2, "v2")?;

    let payload = b"catalog-item-v1".to_vec();
    let obj_path = format!("objects/sha256/{}", try_sha256(&payload)?.to_hex());

    let exported = export_bundle(&ExportRequest {
        bundle_id: "catalog-01".to_owned(),
        artifact_class: ArtifactClass::PackageCatalog,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 5,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 4,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 3,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: payload,
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let base_policy = sample_policy(t_alpha.clone(), &fixture, &crypto);

    // 1. Invalid clock & excessive clock skew fail closed with zero staging.
    let mut bad_clock = sample_policy(t_alpha.clone(), &fixture, &crypto);
    bad_clock.now_epoch_secs = 0;
    let mut sink = RecordingSink::default();
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_clock, &mut sink),
        Err(BundleError::SchemaViolation { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    let mut bad_skew = sample_policy(t_alpha.clone(), &fixture, &crypto);
    bad_skew.max_clock_skew_secs = MAX_CLOCK_SKEW_SECS + 1;
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_skew, &mut sink),
        Err(BundleError::SchemaViolation { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 2. Bounded clock skew: exact boundary accepted, +1s beyond boundary rejected as ExpiredMetadata.
    let mut at_skew_edge = sample_policy(t_alpha.clone(), &fixture, &crypto);
    at_skew_edge.now_epoch_secs = EXPIRES_EPOCH + DEFAULT_CLOCK_SKEW_SECS;
    let mut edge_sink = RecordingSink::default();
    assert!(
        verify_and_import_bundle(&exported.archive_bytes, &at_skew_edge, &mut edge_sink).is_ok()
    );

    let mut past_skew_edge = sample_policy(t_alpha.clone(), &fixture, &crypto);
    past_skew_edge.now_epoch_secs = EXPIRES_EPOCH + DEFAULT_CLOCK_SKEW_SECS + 1;
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &past_skew_edge, &mut sink),
        Err(BundleError::ExpiredMetadata { role: "root" })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 3. Future manifest creation beyond clock skew rejected.
    let mut early_now = sample_policy(t_alpha.clone(), &fixture, &crypto);
    early_now.now_epoch_secs = NOW_EPOCH - DEFAULT_CLOCK_SKEW_SECS - 1;
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &early_now, &mut sink),
        Err(BundleError::SchemaViolation { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 4. Timestamp, snapshot, and targets version rollbacks rejected.
    for (ts_min, sn_min, tg_min) in [(6, 0, 0), (0, 5, 0), (0, 0, 4)] {
        let mut rb_policy = sample_policy(t_alpha.clone(), &fixture, &crypto);
        if let Some(pin) = rb_policy
            .pinned_roots
            .get_mut(&ArtifactClass::PackageCatalog)
        {
            pin.last_timestamp_version = ts_min;
            pin.last_timestamp_sha512 = (ts_min > 0)
                .then(|| try_sha512(b"prev-ts-digest"))
                .transpose()?;
            pin.last_snapshot_version = sn_min;
            pin.last_snapshot_sha512 = (sn_min > 0)
                .then(|| try_sha512(b"prev-sn-digest"))
                .transpose()?;
            pin.last_targets_version = tg_min;
            pin.last_targets_sha512 = (tg_min > 0)
                .then(|| try_sha512(b"prev-tg-digest"))
                .transpose()?;
        }
        assert!(matches!(
            verify_and_import_bundle(&exported.archive_bytes, &rb_policy, &mut sink),
            Err(BundleError::MonotonicityViolation { .. })
        ));
        assert_eq!(sink.stage_calls, 0);
    }

    // 5. Unpinned artifact class fails with TrustRootUnpinned.
    let mut unpinned = sample_policy(t_alpha.clone(), &fixture, &crypto);
    unpinned.pinned_roots.clear();
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &unpinned, &mut sink),
        Err(BundleError::TrustRootUnpinned)
    );
    assert_eq!(sink.stage_calls, 0);

    // 6. Tampered object bytes, missing manifest, extra undeclared object, stray signature file.
    let tampered_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(v) = map.get_mut(&obj_path) {
            v[0] ^= 0xff;
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tampered_obj, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    let missing_manifest = rewrite_archive(&exported.archive_bytes, |map| {
        map.remove("manifest.json");
    })?;
    assert!(matches!(
        verify_and_import_bundle(&missing_manifest, &base_policy, &mut sink),
        Err(BundleError::MissingEntry { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    let extra_payload = b"smuggled-object";
    let extra_path = format!("objects/sha256/{}", try_sha256(extra_payload)?.to_hex());
    let extra_obj = rewrite_archive(&exported.archive_bytes, |map| {
        map.insert(extra_path, extra_payload.to_vec());
    })?;
    assert!(matches!(
        verify_and_import_bundle(&extra_obj, &base_policy, &mut sink),
        Err(BundleError::UndeclaredEntry { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // Stray valid-JSON signature file from an unauthorized key fails closed as UndeclaredEntry.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (_, rogue_sk) = make_keypair("rogue-k9", suite, "rogue");
    let (rogue_sig_path, rogue_sig_bytes) = sign_detached_file(
        BundleRole::Manifest,
        "rogue-k9",
        "manifest.json",
        &exported.manifest_bytes,
        suite,
        &rogue_sk,
        &crypto,
    )?;
    let with_stray_sig = rewrite_archive(&exported.archive_bytes, |map| {
        map.insert(rogue_sig_path, rogue_sig_bytes);
    })?;
    assert!(matches!(
        verify_and_import_bundle(&with_stray_sig, &base_policy, &mut sink),
        Err(BundleError::UndeclaredEntry { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 7. Sink failure semantics: stage failure, fsync failure triggers abort, commit failure.
    let mut fail_stage_sink = RecordingSink {
        fail_stage: Some("disk-full"),
        ..RecordingSink::default()
    };
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &base_policy, &mut fail_stage_sink),
        Err(BundleError::StagingFailed {
            detail: "disk-full"
        })
    );
    assert_eq!(fail_stage_sink.stage_calls, 1);
    assert_eq!(fail_stage_sink.fsync_calls, 0);
    assert_eq!(fail_stage_sink.abort_calls, 0);
    assert_eq!(fail_stage_sink.commit_calls, 0);

    let mut fail_fsync_sink = RecordingSink {
        fail_fsync: Some("fsync-io-error"),
        ..RecordingSink::default()
    };
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &base_policy, &mut fail_fsync_sink),
        Err(BundleError::StagingFailed {
            detail: "fsync-io-error"
        })
    );
    assert_eq!(fail_fsync_sink.stage_calls, 1);
    assert_eq!(fail_fsync_sink.fsync_calls, 1);
    assert_eq!(fail_fsync_sink.abort_calls, 1);
    assert_eq!(fail_fsync_sink.commit_calls, 0);
    assert!(fail_fsync_sink.committed.is_none());

    let mut fail_commit_sink = RecordingSink {
        fail_commit: Some("rename-exdev"),
        ..RecordingSink::default()
    };
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &base_policy, &mut fail_commit_sink),
        Err(BundleError::StagingFailed {
            detail: "rename-exdev"
        })
    );
    assert_eq!(fail_commit_sink.stage_calls, 1);
    assert_eq!(fail_commit_sink.fsync_calls, 1);
    assert_eq!(fail_commit_sink.commit_calls, 1);
    assert_eq!(fail_commit_sink.abort_calls, 1);
    assert!(fail_commit_sink.committed.is_none());
    assert!(fail_commit_sink.staged_pending.is_none());

    Ok(())
}

#[test]
fn foreign_tenant_adoption_ceremony_enforces_provenance_and_zero_execution_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_src = tenant("01941000-0000-7000-8000-000000000002")?;
    let t_dst = tenant("01941000-0000-7000-8000-000000000003")?;
    let fixture = build_fixture(ArtifactClass::CompliancePack, 1, 1, 1, "ad")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let exported = export_bundle(&ExportRequest {
        bundle_id: "pack-foreign-01".to_owned(),
        artifact_class: ArtifactClass::CompliancePack,
        tenant_id: t_src.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"cis-control-pack".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    // 1. Without adoption ceremony, foreign tenant import fails closed with zero staging.
    let no_adopt_policy = sample_policy(t_dst.clone(), &fixture, &crypto);
    let mut sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &no_adopt_policy, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );
    assert_eq!(sink.stage_calls, 0);

    // 2. Construct valid signed adoption ceremony.
    let (auth_spec, auth_sk) = make_keypair("adopt-auth-1", suite, "adopt-seed");
    let subject = encode_adoption_signing_subject(
        &t_src,
        &t_dst,
        "pack-foreign-01",
        &exported.manifest_sha512,
    )?;
    let sig_env = sign_cosignature_envelope(
        SignatureDomain::TenantAuthorization,
        suite,
        &subject,
        &auth_sk,
        &crypto,
    )?;
    let valid_adoption = ForeignTenantAdoption {
        source_tenant_id: t_src.clone(),
        destination_tenant_id: t_dst.clone(),
        adopted_bundle_id: "pack-foreign-01".to_owned(),
        authority_key_id: "adopt-auth-1".to_owned(),
        grant_execution_authority: false,
        preserve_provenance: true,
        signature_envelope: sig_env,
        exception_ref: None,
        assurance_label: None,
    };

    let mut auth_keys = BTreeMap::new();
    auth_keys.insert(
        "adopt-auth-1".to_owned(),
        AdoptionAuthorityKeySet {
            key_id: "adopt-auth-1".to_owned(),
            suite,
            components: auth_spec.components,
        },
    );

    // 3. Refused if grant_execution_authority == true or preserve_provenance == false.
    let mut bad_exec = sample_policy(t_dst.clone(), &fixture, &crypto);
    bad_exec.adoption_authority_keys = auth_keys.clone();
    let mut exec_adopt = valid_adoption.clone();
    exec_adopt.grant_execution_authority = true;
    bad_exec.adoption = Some(exec_adopt);
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_exec, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );
    assert_eq!(sink.stage_calls, 0);

    let mut bad_prov = sample_policy(t_dst.clone(), &fixture, &crypto);
    bad_prov.adoption_authority_keys = auth_keys.clone();
    let mut prov_adopt = valid_adoption.clone();
    prov_adopt.preserve_provenance = false;
    bad_prov.adoption = Some(prov_adopt);
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_prov, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );
    assert_eq!(sink.stage_calls, 0);

    // 4. Valid adoption succeeds with TenantProvenance::Adopted and zero execution authority.
    let mut ok_policy = sample_policy(t_dst.clone(), &fixture, &crypto);
    ok_policy.adoption_authority_keys = auth_keys;
    ok_policy.adoption = Some(valid_adoption);
    let mut ok_sink = RecordingSink::default();
    let adopted_plan = verify_and_import_bundle(&exported.archive_bytes, &ok_policy, &mut ok_sink)?;
    assert_eq!(ok_sink.commit_calls, 1);
    const { assert!(!munio_bundle::import::VerifiedImportPlanInput::AUTO_APPLY_PERMITTED) };
    const { assert!(munio_bundle::import::VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT == 0) };
    assert_eq!(adopted_plan.verified_object_digests().len(), 1);
    assert_eq!(
        *adopted_plan.provenance(),
        TenantProvenance::Adopted {
            source_tenant_id: t_src,
            destination_tenant_id: t_dst,
            authority_key_id: "adopt-auth-1".to_owned(),
        }
    );
    Ok(())
}

#[test]
fn protected_payload_class_enforces_production_stop_gate_on_export_and_import()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::StateSnapshot, 1, 1, 1, "prot")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    // 1. Export fails closed for protected payload class.
    let export_res = export_bundle(&ExportRequest {
        bundle_id: "prot-bundle-01".to_owned(),
        artifact_class: ArtifactClass::StateSnapshot,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::BundleAtRest,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: Vec::new(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    });
    assert_eq!(
        export_res,
        Err(BundleError::CustodyProtection(
            ProtectedSealError::StopGate(StopGateLimitation::ProtectedClassHqc)
        ))
    );

    // 2. Hand-crafted fully-signed protected-class archive ALSO fails closed on import with zero staging!
    let sealed_bytes = b"simulated-mne3-sealed-envelope".to_vec();
    let sealed_sha256 = try_sha256(&sealed_bytes)?;
    let sealed_sha512 = try_sha512(&sealed_bytes)?;
    let sealed_path = format!("objects/sha256/{}", sealed_sha256.to_hex());
    let root_bytes = fixture.root.to_mcj1_bytes()?;

    let mut manifest_entries = vec![
        ManifestEntry {
            path: sealed_path.clone(),
            size: sealed_bytes.len() as u64,
            sha256: sealed_sha256,
            sha512: sealed_sha512,
            content_kind: EntryContentKind::SealedEnvelope,
            extra_fields: BTreeMap::new(),
        },
        ManifestEntry {
            path: "trust/root/1.json".to_owned(),
            size: root_bytes.len() as u64,
            sha256: try_sha256(&root_bytes)?,
            sha512: try_sha512(&root_bytes)?,
            content_kind: EntryContentKind::TrustRoot,
            extra_fields: BTreeMap::new(),
        },
    ];
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let prot_manifest = BundleManifest {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
        bundle_id: "prot-import-01".to_owned(),
        artifact_class: ArtifactClass::StateSnapshot,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::BundleAtRest,
        sealed_projection: Some(SealedBundleProjection {
            suite: MNE3_SUITE_ID.to_owned(),
            recipient_keyset_id: "ks-hospital-01".to_owned(),
            recipient_keyset_epoch: 1,
            envelope_sha512: sealed_sha512,
            plaintext_sha256: Sha256Digest::from_bytes([0xaa; 32]),
            object_path: sealed_path.clone(),
        }),
        entries: manifest_entries,
        critical_extensions: Vec::new(),
        extra_fields: BTreeMap::new(),
    };
    let manifest_bytes = prot_manifest.to_mcj1_bytes()?;

    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: manifest_bytes.len() as u64,
            sha256: try_sha256(&manifest_bytes)?,
            sha512: try_sha512(&manifest_bytes)?,
        },
    );
    targets_map.insert(
        sealed_path.clone(),
        TargetFileDigest {
            size: sealed_bytes.len() as u64,
            sha256: sealed_sha256,
            sha512: sealed_sha512,
        },
    );
    let targets_bytes = TufTargetsMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        targets: targets_map,
        critical_extensions: Vec::new(),
    }
    .to_mcj1_bytes()?;
    let snapshot_bytes = TufSnapshotMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_size: targets_bytes.len() as u64,
        targets_sha256: try_sha256(&targets_bytes)?,
        targets_sha512: try_sha512(&targets_bytes)?,
        manifest_size: manifest_bytes.len() as u64,
        manifest_sha256: try_sha256(&manifest_bytes)?,
        manifest_sha512: try_sha512(&manifest_bytes)?,
        critical_extensions: Vec::new(),
    }
    .to_mcj1_bytes()?;
    let timestamp_bytes = TufTimestampMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: 1,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_size: snapshot_bytes.len() as u64,
        snapshot_sha256: try_sha256(&snapshot_bytes)?,
        snapshot_sha512: try_sha512(&snapshot_bytes)?,
        critical_extensions: Vec::new(),
    }
    .to_mcj1_bytes()?;

    let mut entries = BTreeMap::new();
    entries.insert("manifest.json".to_owned(), manifest_bytes.clone());
    entries.insert(sealed_path, sealed_bytes);
    entries.insert("trust/root/1.json".to_owned(), root_bytes.clone());
    entries.insert("trust/targets.json".to_owned(), targets_bytes.clone());
    entries.insert("trust/snapshot.json".to_owned(), snapshot_bytes.clone());
    entries.insert("trust/timestamp.json".to_owned(), timestamp_bytes.clone());

    for s in &fixture.signers {
        let (target_path, subj): (&str, &[u8]) = match s.role {
            BundleRole::Root => ("trust/root/1.json", &root_bytes),
            BundleRole::Timestamp => ("trust/timestamp.json", &timestamp_bytes),
            BundleRole::Snapshot => ("trust/snapshot.json", &snapshot_bytes),
            BundleRole::Targets => ("trust/targets.json", &targets_bytes),
            BundleRole::Manifest => ("manifest.json", &manifest_bytes),
        };
        let (sp, sb) = sign_detached_file(
            s.role,
            &s.key_id,
            target_path,
            subj,
            suite,
            &s.signing_keys,
            &crypto,
        )?;
        entries.insert(sp, sb);
    }

    let prot_archive = write_mnb1_archive(
        entries.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        BundleLimits::DEFAULT,
    )?;
    let policy = sample_policy(t_alpha, &fixture, &crypto);
    let mut sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&prot_archive, &policy, &mut sink),
        Err(BundleError::CustodyProtection(
            ProtectedSealError::StopGate(StopGateLimitation::ProtectedClassHqc)
        ))
    );
    assert_eq!(sink.stage_calls, 0);
    Ok(())
}

#[test]
fn embedded_evidence_records_require_authenticated_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::EvidenceExport, 1, 1, 1, "ev")?;

    let exported = export_bundle(&ExportRequest {
        bundle_id: "evidence-export-01".to_owned(),
        artifact_class: ArtifactClass::EvidenceExport,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::EvidenceRecord,
            data: sample_evidence_record_bytes(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    // 1. Missing evidence_verifier fails closed with zero staging.
    let no_ev_policy = sample_policy(t_alpha.clone(), &fixture, &crypto);
    let mut sink = RecordingSink::default();
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &no_ev_policy, &mut sink),
        Err(BundleError::EvidenceValidation { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 2. Rejecting evidence_verifier fails closed with zero staging.
    let reject_ev = TestEvidenceVerifier { accept: false };
    let mut reject_policy = sample_policy(t_alpha.clone(), &fixture, &crypto);
    reject_policy.evidence_verifier = Some(&reject_ev);
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &reject_policy, &mut sink),
        Err(BundleError::EvidenceValidation { .. })
    ));
    assert_eq!(sink.stage_calls, 0);

    // 3. Accepting evidence_verifier succeeds and counts verified evidence records.
    let accept_ev = TestEvidenceVerifier { accept: true };
    let mut ok_policy = sample_policy(t_alpha, &fixture, &crypto);
    ok_policy.evidence_verifier = Some(&accept_ev);
    let mut ok_sink = RecordingSink::default();
    let res = verify_and_import_bundle(&exported.archive_bytes, &ok_policy, &mut ok_sink)?;
    assert_eq!(res.verified_evidence_count(), 1);
    assert_eq!(ok_sink.commit_calls, 1);
    Ok(())
}

#[test]
fn bundle_limits_and_roundtrip_divergences_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "lim")?;

    let mut nested = JsonValue::Int(1);
    for _ in 0..8 {
        let mut m = BTreeMap::new();
        m.insert("k".to_owned(), nested);
        nested = JsonValue::Object(m);
    }
    let mut deep_extra = BTreeMap::new();
    deep_extra.insert("x_deep".to_owned(), nested);

    let exported = export_bundle(&ExportRequest {
        bundle_id: "limits-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: vec![b'A'; 64],
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: deep_extra,
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let mut sink = RecordingSink::default();

    // Tight max_manifest_objects (archive has 2: 1 root + 1 object).
    let mut p_objs = sample_policy(t_alpha.clone(), &fixture, &crypto);
    p_objs.limits.max_manifest_objects = 1;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_objs, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Tight max_detached_signatures (archive has 5).
    let mut p_sigs = sample_policy(t_alpha.clone(), &fixture, &crypto);
    p_sigs.limits.max_detached_signatures = 4;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_sigs, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Tight max_signature_file_bytes.
    let mut p_sig_bytes = sample_policy(t_alpha.clone(), &fixture, &crypto);
    p_sig_bytes.limits.max_signature_file_bytes = 16;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_sig_bytes, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Tight max_manifest_bytes.
    let mut p_mf_bytes = sample_policy(t_alpha.clone(), &fixture, &crypto);
    p_mf_bytes.limits.max_manifest_bytes = 32;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_mf_bytes, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Tight max_nesting_depth (manifest has depth 9 via x_deep).
    let mut p_depth = sample_policy(t_alpha.clone(), &fixture, &crypto);
    p_depth.limits.max_nesting_depth = 5;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_depth, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "nesting_depth"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Tight max_single_object_bytes (with larger max_manifest_bytes so ustar lets it through,
    // verifying import.rs enforces single_object_bytes independently).
    let mut p_single = sample_policy(t_alpha, &fixture, &crypto);
    p_single.limits.max_single_object_bytes = 32;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &p_single, &mut sink),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // Round-trip comparator rejects divergent path set, divergent object bytes, and divergent manifest.
    let dropped_entry = rewrite_archive(&exported.archive_bytes, |map| {
        map.remove("trust/timestamp.json");
    })?;
    assert!(matches!(
        compare_round_trip(
            &exported.archive_bytes,
            &dropped_entry,
            &BundleLimits::DEFAULT
        ),
        Err(BundleError::RoundTripMismatch { .. })
    ));

    let obj_path = format!("objects/sha256/{}", try_sha256(&[b'A'; 64])?.to_hex());
    let mutated_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(v) = map.get_mut(&obj_path) {
            v[0] = b'B';
        }
    })?;
    assert!(matches!(
        compare_round_trip(
            &exported.archive_bytes,
            &mutated_obj,
            &BundleLimits::DEFAULT
        ),
        Err(BundleError::RoundTripMismatch { .. })
    ));

    let mutated_manifest = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("manifest.json").cloned()
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(mut val) = mcj1::parse(text)
        {
            if let JsonValue::Object(ref mut m) = val {
                m.insert("x_extra".to_owned(), JsonValue::Bool(true));
            }
            if let Ok(canon) = val.to_canonical_string() {
                map.insert("manifest.json".to_owned(), canon.into_bytes());
            }
        }
    })?;
    assert!(matches!(
        compare_round_trip(
            &exported.archive_bytes,
            &mutated_manifest,
            &BundleLimits::DEFAULT
        ),
        Err(BundleError::RoundTripMismatch { .. })
    ));
    Ok(())
}

#[test]
fn export_bundle_rejects_invalid_requests_and_enforces_limits()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fix1 = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "exp1")?;
    let fix3 = build_fixture(ArtifactClass::PolicyBundle, 3, 3, 3, "exp3")?;
    let other_class_fix = build_fixture(ArtifactClass::PackageCatalog, 1, 1, 1, "expc")?;

    let run_export = |roots: Vec<TufRootMetadata>,
                      objects: Vec<ExportObject>,
                      limits: BundleLimits,
                      signers: &[RoleSigningKey]| {
        let req = ExportRequest {
            bundle_id: "export-checks-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: roots,
            timestamp_version: 1,
            timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
            snapshot_version: 1,
            snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
            targets_version: 1,
            targets_expires_at_epoch_secs: EXPIRES_EPOCH,
            objects,
            manifest_extra_fields: BTreeMap::new(),
            limits,
            role_signers: signers,
            signer: &crypto,
            verifier: &crypto,
        };
        export_bundle(&req)
    };

    // Empty root chain rejected.
    assert!(matches!(
        run_export(Vec::new(), Vec::new(), BundleLimits::DEFAULT, &fix1.signers),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Root artifact_class mismatch rejected.
    assert!(matches!(
        run_export(
            vec![other_class_fix.root.clone()],
            Vec::new(),
            BundleLimits::DEFAULT,
            &fix1.signers
        ),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Non-contiguous root chain [1, 3] rejected.
    assert!(matches!(
        run_export(
            vec![fix1.root.clone(), fix3.root.clone()],
            Vec::new(),
            BundleLimits::DEFAULT,
            &fix1.signers
        ),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Too many detached signers rejected.
    let mut lim_sigs = BundleLimits::DEFAULT;
    lim_sigs.max_detached_signatures = 4;
    assert_eq!(
        run_export(vec![fix1.root.clone()], Vec::new(), lim_sigs, &fix1.signers),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures"
        })
    );

    // Invalid object content_kind (TrustRoot) rejected.
    let bad_kind_obj = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::TrustRoot,
        data: b"not-a-root".to_vec(),
        extra_fields: BTreeMap::new(),
    };
    assert!(matches!(
        run_export(
            vec![fix1.root.clone()],
            vec![bad_kind_obj],
            BundleLimits::DEFAULT,
            &fix1.signers
        ),
        Err(BundleError::SchemaViolation { .. })
    ));

    // Duplicate content-addressed object rejected.
    let dup_obj = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::Object,
        data: b"duplicate-payload".to_vec(),
        extra_fields: BTreeMap::new(),
    };
    assert!(matches!(
        run_export(
            vec![fix1.root.clone()],
            vec![dup_obj.clone(), dup_obj.clone()],
            BundleLimits::DEFAULT,
            &fix1.signers
        ),
        Err(BundleError::SchemaViolation { .. })
    ));

    // Single object limit exceeded on root metadata.
    let mut lim_root = BundleLimits::DEFAULT;
    lim_root.max_single_object_bytes = 64;
    assert_eq!(
        run_export(vec![fix1.root.clone()], Vec::new(), lim_root, &fix1.signers),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    // Single object limit exceeded on payload object (root fits, payload does not).
    let root_len = fix1.root.to_mcj1_bytes()?.len() as u64;
    let mut lim_obj = BundleLimits::DEFAULT;
    lim_obj.max_single_object_bytes = root_len;
    let big_obj = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::Object,
        data: vec![b'X'; usize::try_from(root_len).unwrap_or(0) + 16],
        extra_fields: BTreeMap::new(),
    };
    assert_eq!(
        run_export(
            vec![fix1.root.clone()],
            vec![big_obj],
            lim_obj,
            &fix1.signers
        ),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    // max_manifest_objects exceeded (1 root + 1 object = 2 > 1).
    let mut lim_m_objs = BundleLimits::DEFAULT;
    lim_m_objs.max_manifest_objects = 1;
    assert_eq!(
        run_export(
            vec![fix1.root.clone()],
            vec![dup_obj],
            lim_m_objs,
            &fix1.signers
        ),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects"
        })
    );

    // max_manifest_bytes exceeded.
    let mut lim_m_bytes = BundleLimits::DEFAULT;
    lim_m_bytes.max_manifest_bytes = 64;
    assert_eq!(
        run_export(
            vec![fix1.root.clone()],
            Vec::new(),
            lim_m_bytes,
            &fix1.signers
        ),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes"
        })
    );

    // Exact-at-limit export succeeds when every bound equals the exact exported count/size.
    let exact_obj = ExportObject {
        algorithm: ObjectDigestAlgorithm::Sha256,
        content_kind: EntryContentKind::Object,
        data: vec![b'E'; usize::try_from(root_len).unwrap_or(0)],
        extra_fields: BTreeMap::new(),
    };
    let baseline = run_export(
        vec![fix1.root.clone()],
        vec![exact_obj.clone()],
        BundleLimits::DEFAULT,
        &fix1.signers,
    )?;
    let baseline_entries = read_mnb1_archive(&baseline.archive_bytes, BundleLimits::DEFAULT)?;
    let max_sig_len = baseline_entries
        .iter()
        .filter(|e| e.path.starts_with("signatures/"))
        .map(|e| e.content.len() as u64)
        .max()
        .unwrap_or(0);
    let exact_manifest_len = baseline.manifest_bytes.len() as u64;
    let exact_limits = BundleLimits {
        max_manifest_objects: 2,
        max_total_expanded_bytes: BundleLimits::DEFAULT.max_total_expanded_bytes,
        max_single_object_bytes: root_len,
        max_manifest_bytes: exact_manifest_len,
        max_nesting_depth: BundleLimits::DEFAULT.max_nesting_depth,
        max_path_bytes: BundleLimits::DEFAULT.max_path_bytes,
        max_detached_signatures: fix1.signers.len(),
        max_signature_file_bytes: max_sig_len,
    };
    assert_eq!(
        run_export(
            vec![fix1.root.clone()],
            vec![exact_obj],
            exact_limits,
            &fix1.signers
        )?
        .archive_bytes,
        baseline.archive_bytes
    );

    // max_signature_file_bytes exceeded.
    let mut lim_sig_bytes = BundleLimits::DEFAULT;
    lim_sig_bytes.max_signature_file_bytes = 64;
    assert_eq!(
        run_export(
            vec![fix1.root.clone()],
            Vec::new(),
            lim_sig_bytes,
            &fix1.signers
        ),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes"
        })
    );

    // Duplicate role signer key_id rejected.
    let mut dup_signers = Vec::new();
    for s in &fix1.signers {
        let sk_clone: Vec<SigningComponentKey> = s
            .signing_keys
            .iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect();
        dup_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: sk_clone,
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        });
    }
    let first = &fix1.signers[0];
    dup_signers.push(RoleSigningKey {
        role: first.role,
        key_id: first.key_id.clone(),
        suite: first.suite,
        signing_keys: first
            .signing_keys
            .iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect(),
        exception_ref: first.exception_ref,
        assurance_label: first.assurance_label,
    });
    assert!(matches!(
        run_export(
            vec![fix1.root.clone()],
            Vec::new(),
            BundleLimits::DEFAULT,
            &dup_signers
        ),
        Err(BundleError::SchemaViolation { .. })
    ));

    Ok(())
}

#[test]
fn compare_round_trip_enforces_all_limits_and_metadata_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fixture = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "rt")?;

    let payload = vec![b'P'; 200];
    let exported = export_bundle(&ExportRequest {
        bundle_id: "rt-checks-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha,
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fixture.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: payload,
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fixture.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let mut lim_mf = BundleLimits::DEFAULT;
    lim_mf.max_manifest_bytes = 32;
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &exported.archive_bytes, &lim_mf),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes"
        })
    );

    let mut lim_objs = BundleLimits::DEFAULT;
    lim_objs.max_manifest_objects = 1;
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &exported.archive_bytes, &lim_objs),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects"
        })
    );

    let mut lim_single = BundleLimits::DEFAULT;
    lim_single.max_single_object_bytes = 64;
    assert_eq!(
        compare_round_trip(
            &exported.archive_bytes,
            &exported.archive_bytes,
            &lim_single
        ),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    // Archive with only trust files (no objects/*) hits single_object_bytes on trust/root/1.json.
    let no_objects = rewrite_archive(&exported.archive_bytes, |map| {
        map.retain(|k, _| !k.starts_with("objects/"));
    })?;
    let mut lim_trust = BundleLimits::DEFAULT;
    lim_trust.max_single_object_bytes = 64;
    assert_eq!(
        compare_round_trip(&no_objects, &no_objects, &lim_trust),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    let mut lim_sig_bytes = BundleLimits::DEFAULT;
    lim_sig_bytes.max_signature_file_bytes = 32;
    assert_eq!(
        compare_round_trip(
            &exported.archive_bytes,
            &exported.archive_bytes,
            &lim_sig_bytes
        ),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes"
        })
    );

    let mut lim_sig_count = BundleLimits::DEFAULT;
    lim_sig_count.max_detached_signatures = 4;
    assert_eq!(
        compare_round_trip(
            &exported.archive_bytes,
            &exported.archive_bytes,
            &lim_sig_count
        ),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures"
        })
    );

    // Exact-at-limit comparison succeeds across every limit dimension simultaneously.
    let exact_entries = read_mnb1_archive(&exported.archive_bytes, BundleLimits::DEFAULT)?;
    let exact_mf_len = exported.manifest_bytes.len() as u64;
    let exact_max_trust_len = exact_entries
        .iter()
        .filter(|e| e.path.starts_with("trust/"))
        .map(|e| e.content.len() as u64)
        .max()
        .unwrap_or(0);
    let exact_max_sig_len = exact_entries
        .iter()
        .filter(|e| e.path.starts_with("signatures/"))
        .map(|e| e.content.len() as u64)
        .max()
        .unwrap_or(0);
    let exact_sig_count = exact_entries
        .iter()
        .filter(|e| e.path.starts_with("signatures/"))
        .count();
    let exact_sized_archive = rewrite_archive(&exported.archive_bytes, |map| {
        let obj_key = map
            .keys()
            .find(|k| k.starts_with("objects/"))
            .cloned()
            .unwrap_or_default();
        if !obj_key.is_empty() {
            map.insert(
                obj_key,
                vec![b'P'; usize::try_from(exact_max_trust_len).unwrap_or(0)],
            );
        }
    })?;
    let exact_rt_limits = BundleLimits {
        max_manifest_objects: 2,
        max_total_expanded_bytes: BundleLimits::DEFAULT.max_total_expanded_bytes,
        max_single_object_bytes: exact_max_trust_len,
        max_manifest_bytes: exact_mf_len,
        max_nesting_depth: BundleLimits::DEFAULT.max_nesting_depth,
        max_path_bytes: BundleLimits::DEFAULT.max_path_bytes,
        max_detached_signatures: exact_sig_count,
        max_signature_file_bytes: exact_max_sig_len,
    };
    let exact_report =
        compare_round_trip(&exact_sized_archive, &exact_sized_archive, &exact_rt_limits)?;
    assert!(exact_report.archive_bytes_identical);
    assert_eq!(exact_report.object_count, 1);

    // Asymmetric (bigger vs smaller) checks in BOTH argument orders catch `||` -> `&&` and
    // single-sided bound regressions on every checked entry class.
    let bigger_mf = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("manifest.json").cloned()
            && let Ok(mut mf) = BundleManifest::from_mcj1_bytes(&raw)
        {
            mf.extra_fields.insert(
                "pad".to_owned(),
                JsonValue::String("xxxxxxxxxxxxxxxx".to_owned()),
            );
            if let Ok(b) = mf.to_mcj1_bytes() {
                map.insert("manifest.json".to_owned(), b);
            }
        }
    })?;
    let mut asym_mf = BundleLimits::DEFAULT;
    asym_mf.max_manifest_bytes = exact_mf_len;
    assert_eq!(
        compare_round_trip(&bigger_mf, &exported.archive_bytes, &asym_mf),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes"
        })
    );
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &bigger_mf, &asym_mf),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes"
        })
    );

    let smaller_mf_objs = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("manifest.json").cloned()
            && let Ok(mut mf) = BundleManifest::from_mcj1_bytes(&raw)
        {
            mf.entries.truncate(1);
            if let Ok(b) = mf.to_mcj1_bytes() {
                map.insert("manifest.json".to_owned(), b);
            }
        }
    })?;
    let mut asym_mf_objs = BundleLimits::DEFAULT;
    asym_mf_objs.max_manifest_objects = 1;
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &smaller_mf_objs, &asym_mf_objs),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects"
        })
    );
    assert_eq!(
        compare_round_trip(&smaller_mf_objs, &exported.archive_bytes, &asym_mf_objs),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects"
        })
    );

    let bigger_obj = rewrite_archive(&exported.archive_bytes, |map| {
        let obj_key = map
            .keys()
            .find(|k| k.starts_with("objects/"))
            .cloned()
            .unwrap_or_default();
        if !obj_key.is_empty() {
            map.insert(obj_key, vec![b'P'; 250]);
        }
    })?;
    let mut asym_obj = BundleLimits::DEFAULT;
    asym_obj.max_single_object_bytes = 200;
    assert_eq!(
        compare_round_trip(&bigger_obj, &exported.archive_bytes, &asym_obj),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &bigger_obj, &asym_obj),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    let bigger_sig = rewrite_archive(&exported.archive_bytes, |map| {
        let sig_key = map
            .keys()
            .find(|k| k.starts_with("signatures/"))
            .cloned()
            .unwrap_or_default();
        if !sig_key.is_empty() {
            map.insert(
                sig_key,
                vec![b' '; usize::try_from(exact_max_sig_len + 16).unwrap_or(0)],
            );
        }
    })?;
    let mut asym_sig = BundleLimits::DEFAULT;
    asym_sig.max_signature_file_bytes = exact_max_sig_len;
    assert_eq!(
        compare_round_trip(&bigger_sig, &exported.archive_bytes, &asym_sig),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes"
        })
    );
    assert_eq!(
        compare_round_trip(&exported.archive_bytes, &bigger_sig, &asym_sig),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes"
        })
    );

    let bigger_trust = rewrite_archive(&no_objects, |map| {
        map.insert(
            "trust/timestamp.json".to_owned(),
            vec![b' '; usize::try_from(exact_max_trust_len + 16).unwrap_or(0)],
        );
    })?;
    let mut asym_trust = BundleLimits::DEFAULT;
    asym_trust.max_single_object_bytes = exact_max_trust_len;
    assert_eq!(
        compare_round_trip(&bigger_trust, &no_objects, &asym_trust),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );
    assert_eq!(
        compare_round_trip(&no_objects, &bigger_trust, &asym_trust),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes"
        })
    );

    // Divergent trust metadata rejected.
    let diff_ts = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/timestamp.json").cloned()
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(mut val) = mcj1::parse(text)
        {
            if let JsonValue::Object(ref mut m) = val {
                m.insert("version".to_owned(), JsonValue::Int(99));
            }
            if let Ok(canon) = val.to_canonical_string() {
                map.insert("trust/timestamp.json".to_owned(), canon.into_bytes());
            }
        }
    })?;
    assert!(matches!(
        compare_round_trip(&exported.archive_bytes, &diff_ts, &BundleLimits::DEFAULT),
        Err(BundleError::RoundTripMismatch { .. })
    ));

    // Non-UTF-8 trust metadata rejected in both positions.
    let non_utf8_ts = rewrite_archive(&exported.archive_bytes, |map| {
        map.insert("trust/timestamp.json".to_owned(), vec![0xff, 0xfe]);
    })?;
    assert!(matches!(
        compare_round_trip(
            &non_utf8_ts,
            &exported.archive_bytes,
            &BundleLimits::DEFAULT
        ),
        Err(BundleError::SchemaViolation { .. })
    ));
    assert!(matches!(
        compare_round_trip(
            &exported.archive_bytes,
            &non_utf8_ts,
            &BundleLimits::DEFAULT
        ),
        Err(BundleError::SchemaViolation { .. })
    ));

    // Missing manifest.json in both compared archives rejected.
    let no_manifest = rewrite_archive(&exported.archive_bytes, |map| {
        map.remove("manifest.json");
    })?;
    assert!(matches!(
        compare_round_trip(&no_manifest, &no_manifest, &BundleLimits::DEFAULT),
        Err(BundleError::RoundTripMismatch { .. })
    ));

    Ok(())
}

#[test]
fn import_rejects_every_tuf_chain_digest_signature_tenant_and_evidence_violation()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let t_beta = tenant("01941000-0000-7000-8000-000000000002")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let fix2 = build_fixture(ArtifactClass::PolicyBundle, 2, 2, 2, "imp2")?;

    let payload = b"object-payload-for-import-matrix".to_vec();
    let obj_path = format!("objects/sha256/{}", try_sha256(&payload)?.to_hex());

    let exported = export_bundle(&ExportRequest {
        bundle_id: "import-matrix-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix2.root.clone()],
        timestamp_version: 2,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 2,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 2,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: payload.clone(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix2.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let base_policy = sample_policy(t_alpha.clone(), &fix2, &crypto);
    let mut sink = RecordingSink::default();

    // 1. Missing required TUF files fail closed with MissingEntry.
    for required in [
        "trust/timestamp.json",
        "trust/snapshot.json",
        "trust/targets.json",
        "trust/root/2.json",
    ] {
        let missing = rewrite_archive(&exported.archive_bytes, |map| {
            map.remove(required);
        })?;
        assert!(matches!(
            verify_and_import_bundle(&missing, &base_policy, &mut sink),
            Err(BundleError::MissingEntry { .. })
        ));
    }

    // 2. Single-object size limit enforced on each trust metadata path.
    let parsed_entries = read_mnb1_archive(&exported.archive_bytes, BundleLimits::DEFAULT)?;
    let entry_sizes: BTreeMap<String, usize> = parsed_entries
        .iter()
        .map(|e| (e.path.clone(), e.content.len()))
        .collect();
    for trust_path in [
        "trust/root/2.json",
        "trust/timestamp.json",
        "trust/snapshot.json",
        "trust/targets.json",
    ] {
        let mut big = rewrite_archive(&exported.archive_bytes, |map| {
            if let Some(v) = map.get_mut(trust_path) {
                v.extend_from_slice(&vec![b' '; 4096]);
            }
        })?;
        let mut p_lim = sample_policy(t_alpha.clone(), &fix2, &crypto);
        let max_other = entry_sizes
            .iter()
            .filter(|(k, _)| k.as_str() != trust_path)
            .map(|(_, &v)| v as u64)
            .max()
            .unwrap_or(512);
        p_lim.limits.max_single_object_bytes = max_other + 128;
        assert_eq!(
            verify_and_import_bundle(&big, &p_lim, &mut sink),
            Err(BundleError::SizeLimit {
                dimension: "single_object_bytes"
            })
        );
        big.clear();
    }

    // 3. Detached signature path vs metadata mismatch (role or key_id).
    let sig_path = "signatures/manifest/manifest-k1-imp2.json";
    let bad_sig_kid = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get(sig_path).cloned()
            && let Ok(mut sig) = DetachedSignatureFile::from_mcj1_bytes(&raw)
        {
            sig.key_id = "other-key".to_owned();
            if let Ok(b) = sig.to_mcj1_bytes() {
                map.insert(sig_path.to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_sig_kid, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Detached signature suite mismatch and subject digest mismatch.
    let bad_sig_suite = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get(sig_path).cloned()
            && let Ok(mut sig) = DetachedSignatureFile::from_mcj1_bytes(&raw)
        {
            sig.suite = SignatureSuite::Mns2Ed25519MlDsa65;
            if let Ok(b) = sig.to_mcj1_bytes() {
                map.insert(sig_path.to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_sig_suite, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    let wrong_subject_sha256 = try_sha256(b"wrong-subject")?;
    let bad_sig_digest = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get(sig_path).cloned()
            && let Ok(mut sig) = DetachedSignatureFile::from_mcj1_bytes(&raw)
        {
            sig.subject_sha256 = wrong_subject_sha256;
            if let Ok(b) = sig.to_mcj1_bytes() {
                map.insert(sig_path.to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_sig_digest, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // 4. Manifest entry missing from archive, size mismatch, and CAS path hex mismatch.
    let missing_obj = rewrite_archive(&exported.archive_bytes, |map| {
        map.remove(&obj_path);
    })?;
    assert!(matches!(
        verify_and_import_bundle(&missing_obj, &base_policy, &mut sink),
        Err(BundleError::MissingEntry { .. })
    ));

    let bad_len_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(v) = map.get_mut(&obj_path) {
            v.push(0);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_len_obj, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    let fake_hex_path = format!("objects/sha256/{}", "0".repeat(64));
    let bad_cas_path = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.remove(&obj_path) {
            map.insert(fake_hex_path.clone(), bytes);
        }
        if let Some(raw) = map.get("manifest.json").cloned()
            && let Ok(mut mf) = BundleManifest::from_mcj1_bytes(&raw)
        {
            for entry in &mut mf.entries {
                if entry.path == obj_path {
                    entry.path = fake_hex_path.clone();
                }
            }
            mf.entries.sort_by(|a, b| a.path.cmp(&b.path));
            if let Ok(b) = mf.to_mcj1_bytes() {
                map.insert("manifest.json".to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_cas_path, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // 5. Root verification errors: pinned artifact_class mismatch, older root in archive,
    //    diverging root at pinned version, skipped rotation version, regressed revocation/floor,
    //    local/anchor floor tenant mismatch.
    let mut wrong_pin_class = sample_policy(t_alpha.clone(), &fix2, &crypto);
    if let Some(pin) = wrong_pin_class
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.root.artifact_class = ArtifactClass::PackageCatalog;
    }
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &wrong_pin_class, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Pinned at version 3 while archive only has root version 2 -> MonotonicityViolation.
    let fix3 = build_fixture(ArtifactClass::PolicyBundle, 3, 3, 3, "imp3")?;
    let newer_pin_policy = sample_policy(t_alpha.clone(), &fix3, &crypto);
    assert!(matches!(
        verify_and_import_bundle(&exported.archive_bytes, &newer_pin_policy, &mut sink),
        Err(BundleError::MonotonicityViolation { .. })
    ));

    // Archive root at pinned version 2 diverges from pinned bytes -> TrustChainInvalid.
    let fix2_alt = build_fixture(ArtifactClass::PolicyBundle, 2, 2, 2, "imp2-alt")?;
    let alt_root_bytes = fix2_alt.root.to_mcj1_bytes()?;
    let mut alt_map_mf = BundleManifest::from_mcj1_bytes(&exported.manifest_bytes)?;
    for entry in &mut alt_map_mf.entries {
        if entry.path == "trust/root/2.json" {
            entry.size = alt_root_bytes.len() as u64;
            entry.sha256 = try_sha256(&alt_root_bytes)?;
            entry.sha512 = try_sha512(&alt_root_bytes)?;
        }
    }
    let alt_mf_bytes = alt_map_mf.to_mcj1_bytes()?;
    let diverged_pinned = rewrite_archive(&exported.archive_bytes, |map| {
        map.insert("trust/root/2.json".to_owned(), alt_root_bytes.clone());
        map.insert("manifest.json".to_owned(), alt_mf_bytes.clone());
    })?;
    assert!(matches!(
        verify_and_import_bundle(&diverged_pinned, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Skipped rotation version: pinned v1, archive has v3 only -> TrustChainInvalid.
    let fix1 = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "imp1")?;
    let fix3_bundle = export_bundle(&ExportRequest {
        bundle_id: "skip-root-3".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix3.root.clone()],
        timestamp_version: 3,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 3,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 3,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: Vec::new(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix3.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let pin_v1 = sample_policy(t_alpha.clone(), &fix1, &crypto);
    assert!(matches!(
        verify_and_import_bundle(&fix3_bundle.archive_bytes, &pin_v1, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Rotated root regressing revocation_epoch or trust_floor_epoch -> MonotonicityViolation.
    for (rev_ep, floor_ep) in [(1u64, 2u64), (2u64, 1u64)] {
        let bad_next = build_fixture(ArtifactClass::PolicyBundle, 3, floor_ep, rev_ep, "reg")?;
        let mut rot_signers = Vec::new();
        for s in &fix2.signers {
            if s.role == BundleRole::Root {
                rot_signers.push(RoleSigningKey {
                    role: s.role,
                    key_id: s.key_id.clone(),
                    suite: s.suite,
                    signing_keys: s
                        .signing_keys
                        .iter()
                        .map(|k| SigningComponentKey {
                            algorithm: k.algorithm.clone(),
                            key_id: k.key_id.clone(),
                            secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                        })
                        .collect(),
                    exception_ref: None,
                    assurance_label: None,
                });
            }
        }
        for s in &bad_next.signers {
            rot_signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: s
                    .signing_keys
                    .iter()
                    .map(|k| SigningComponentKey {
                        algorithm: k.algorithm.clone(),
                        key_id: k.key_id.clone(),
                        secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                    })
                    .collect(),
                exception_ref: None,
                assurance_label: None,
            });
        }
        let reg_bundle = export_bundle(&ExportRequest {
            bundle_id: "reg-root".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: vec![fix2.root.clone(), bad_next.root.clone()],
            timestamp_version: 3,
            timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
            snapshot_version: 3,
            snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
            targets_version: 3,
            targets_expires_at_epoch_secs: EXPIRES_EPOCH,
            objects: Vec::new(),
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::DEFAULT,
            role_signers: &rot_signers,
            signer: &crypto,
            verifier: &crypto,
        })?;
        assert!(matches!(
            verify_and_import_bundle(&reg_bundle.archive_bytes, &base_policy, &mut sink),
            Err(BundleError::MonotonicityViolation { .. })
        ));
    }

    // Local and anchor floor checkpoint tenant mismatch -> TrustFloor(TenantMismatch).
    let mut bad_local_tenant = sample_policy(t_alpha.clone(), &fix2, &crypto);
    if let Some(pin) = bad_local_tenant
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.local_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_beta.clone(),
            epoch: 2,
            state_digest: fix2.root_sha512,
        });
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_local_tenant, &mut sink),
        Err(BundleError::TrustFloor(KernelError::TenantMismatch))
    );

    let mut bad_anchor_tenant = sample_policy(t_alpha.clone(), &fix2, &crypto);
    if let Some(pin) = bad_anchor_tenant
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.anchor_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_beta.clone(),
            epoch: 2,
            state_digest: fix2.root_sha512,
        });
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_anchor_tenant, &mut sink),
        Err(BundleError::TrustFloor(KernelError::TenantMismatch))
    );

    // 6. TUF timestamp/snapshot/targets expiry, digest, version, and bijection violations.
    let mut long_root = fix2.root.clone();
    long_root.expires_at_epoch_secs = EXPIRES_EPOCH + 10_000;
    let long_root_bytes = long_root.to_mcj1_bytes()?;
    let long_fix = TestBundleFixture {
        root: long_root.clone(),
        root_sha512: try_sha512(&long_root_bytes)?,
        signers: fix2
            .signers
            .iter()
            .map(|s| RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: s
                    .signing_keys
                    .iter()
                    .map(|k| SigningComponentKey {
                        algorithm: k.algorithm.clone(),
                        key_id: k.key_id.clone(),
                        secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                    })
                    .collect(),
                exception_ref: None,
                assurance_label: None,
            })
            .collect(),
    };
    for (ts_exp, sn_exp, tg_exp, expected_role) in [
        (NOW_EPOCH - 500, EXPIRES_EPOCH, EXPIRES_EPOCH, "timestamp"),
        (EXPIRES_EPOCH, NOW_EPOCH - 500, EXPIRES_EPOCH, "snapshot"),
        (EXPIRES_EPOCH, EXPIRES_EPOCH, NOW_EPOCH - 500, "targets"),
    ] {
        let exp_b = export_bundle(&ExportRequest {
            bundle_id: "expiry-role".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: vec![long_fix.root.clone()],
            timestamp_version: 2,
            timestamp_expires_at_epoch_secs: ts_exp,
            snapshot_version: 2,
            snapshot_expires_at_epoch_secs: sn_exp,
            targets_version: 2,
            targets_expires_at_epoch_secs: tg_exp,
            objects: Vec::new(),
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::DEFAULT,
            role_signers: &long_fix.signers,
            signer: &crypto,
            verifier: &crypto,
        })?;
        let p = sample_policy(t_alpha.clone(), &long_fix, &crypto);
        assert_eq!(
            verify_and_import_bundle(&exp_b.archive_bytes, &p, &mut sink),
            Err(BundleError::ExpiredMetadata {
                role: expected_role
            })
        );
    }

    // Helper to resign a modified TUF file inside the archive using fix2 signers.
    let find_signer = |role: BundleRole| -> &RoleSigningKey {
        fix2.signers
            .iter()
            .find(|s| s.role == role)
            .unwrap_or(&fix2.signers[0])
    };

    // Snapshot digest mismatch against timestamp.
    let bad_snap_digest = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/snapshot.json").cloned()
            && let Ok(mut sn) = TufSnapshotMetadata::from_mcj1_bytes(&raw)
        {
            sn.version = 9;
            if let Ok(b) = sn.to_mcj1_bytes() {
                map.insert("trust/snapshot.json".to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_snap_digest, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // Snapshot version disagrees with timestamp (re-sign timestamp so digest matches!).
    let snap_ver_mismatch = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/timestamp.json").cloned()
            && let Ok(mut ts) = TufTimestampMetadata::from_mcj1_bytes(&raw)
        {
            ts.snapshot_version = 99;
            if let Ok(tb) = ts.to_mcj1_bytes() {
                let ts_signer = find_signer(BundleRole::Timestamp);
                if let Ok((sp, sb)) = sign_detached_file(
                    BundleRole::Timestamp,
                    &ts_signer.key_id,
                    "trust/timestamp.json",
                    &tb,
                    suite,
                    &ts_signer.signing_keys,
                    &crypto,
                ) {
                    map.insert("trust/timestamp.json".to_owned(), tb);
                    map.insert(sp, sb);
                }
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&snap_ver_mismatch, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Targets digest mismatch against snapshot.
    let bad_tg_digest = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            tg.version = 9;
            if let Ok(b) = tg.to_mcj1_bytes() {
                map.insert("trust/targets.json".to_owned(), b);
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&bad_tg_digest, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // Targets version disagrees with snapshot (re-sign snapshot + timestamp).
    let tg_ver_mismatch = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/snapshot.json").cloned()
            && let Ok(mut sn) = TufSnapshotMetadata::from_mcj1_bytes(&raw)
        {
            sn.targets_version = 99;
            if let Ok(snb) = sn.to_mcj1_bytes() {
                let sn_signer = find_signer(BundleRole::Snapshot);
                let ts_signer = find_signer(BundleRole::Timestamp);
                if let Ok((sp_sn, sb_sn)) = sign_detached_file(
                    BundleRole::Snapshot,
                    &sn_signer.key_id,
                    "trust/snapshot.json",
                    &snb,
                    suite,
                    &sn_signer.signing_keys,
                    &crypto,
                ) {
                    map.insert("trust/snapshot.json".to_owned(), snb.clone());
                    map.insert(sp_sn, sb_sn);
                    if let Some(traw) = map.get("trust/timestamp.json").cloned()
                        && let Ok(mut ts) = TufTimestampMetadata::from_mcj1_bytes(&traw)
                        && let Ok(snb_h256) = try_sha256(&snb)
                        && let Ok(snb_h512) = try_sha512(&snb)
                    {
                        ts.snapshot_size = snb.len() as u64;
                        ts.snapshot_sha256 = snb_h256;
                        ts.snapshot_sha512 = snb_h512;
                        if let Ok(tb) = ts.to_mcj1_bytes()
                            && let Ok((sp_ts, sb_ts)) = sign_detached_file(
                                BundleRole::Timestamp,
                                &ts_signer.key_id,
                                "trust/timestamp.json",
                                &tb,
                                suite,
                                &ts_signer.signing_keys,
                                &crypto,
                            )
                        {
                            map.insert("trust/timestamp.json".to_owned(), tb);
                            map.insert(sp_ts, sb_ts);
                        }
                    }
                }
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_ver_mismatch, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Targets missing manifest.json / targets missing object / targets extra object / targets bad object digest.
    let resign_tuf_from_targets = |map: &mut BTreeMap<String, Vec<u8>>, tg: &TufTargetsMetadata| {
        let Ok(tgb) = tg.to_mcj1_bytes() else {
            return;
        };
        let tg_s = find_signer(BundleRole::Targets);
        let sn_s = find_signer(BundleRole::Snapshot);
        let ts_s = find_signer(BundleRole::Timestamp);
        if let Ok((sp, sb)) = sign_detached_file(
            BundleRole::Targets,
            &tg_s.key_id,
            "trust/targets.json",
            &tgb,
            suite,
            &tg_s.signing_keys,
            &crypto,
        ) {
            map.insert("trust/targets.json".to_owned(), tgb.clone());
            map.insert(sp, sb);
        }
        if let Some(sraw) = map.get("trust/snapshot.json").cloned()
            && let Ok(mut sn) = TufSnapshotMetadata::from_mcj1_bytes(&sraw)
            && let Ok(tgb_h256) = try_sha256(&tgb)
            && let Ok(tgb_h512) = try_sha512(&tgb)
        {
            sn.targets_size = tgb.len() as u64;
            sn.targets_sha256 = tgb_h256;
            sn.targets_sha512 = tgb_h512;
            if let Ok(snb) = sn.to_mcj1_bytes() {
                if let Ok((sp, sb)) = sign_detached_file(
                    BundleRole::Snapshot,
                    &sn_s.key_id,
                    "trust/snapshot.json",
                    &snb,
                    suite,
                    &sn_s.signing_keys,
                    &crypto,
                ) {
                    map.insert("trust/snapshot.json".to_owned(), snb.clone());
                    map.insert(sp, sb);
                }
                if let Some(traw) = map.get("trust/timestamp.json").cloned()
                    && let Ok(mut ts) = TufTimestampMetadata::from_mcj1_bytes(&traw)
                    && let Ok(snb_h256) = try_sha256(&snb)
                    && let Ok(snb_h512) = try_sha512(&snb)
                {
                    ts.snapshot_size = snb.len() as u64;
                    ts.snapshot_sha256 = snb_h256;
                    ts.snapshot_sha512 = snb_h512;
                    if let Ok(tb) = ts.to_mcj1_bytes()
                        && let Ok((sp, sb)) = sign_detached_file(
                            BundleRole::Timestamp,
                            &ts_s.key_id,
                            "trust/timestamp.json",
                            &tb,
                            suite,
                            &ts_s.signing_keys,
                            &crypto,
                        )
                    {
                        map.insert("trust/timestamp.json".to_owned(), tb);
                        map.insert(sp, sb);
                    }
                }
            }
        }
    };

    // Targets missing manifest.json -> TrustChainInvalid.
    let tg_no_mf = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            tg.targets.remove("manifest.json");
            resign_tuf_from_targets(map, &tg);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_no_mf, &base_policy, &mut sink),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Targets manifest.json digest mismatch -> DigestMismatch.
    let wrong_manifest_sha256 = try_sha256(b"wrong-manifest")?;
    let tg_bad_mf = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            if let Some(td) = tg.targets.get_mut("manifest.json") {
                td.sha256 = wrong_manifest_sha256;
            }
            resign_tuf_from_targets(map, &tg);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_bad_mf, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // Targets missing archive object -> UndeclaredEntry.
    let tg_missing_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            tg.targets.remove(&obj_path);
            resign_tuf_from_targets(map, &tg);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_missing_obj, &base_policy, &mut sink),
        Err(BundleError::UndeclaredEntry { .. })
    ));

    // Targets bad object digest -> DigestMismatch.
    let wrong_obj_sha512 = try_sha512(b"wrong-obj")?;
    let tg_bad_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            if let Some(td) = tg.targets.get_mut(&obj_path) {
                td.sha512 = wrong_obj_sha512;
            }
            resign_tuf_from_targets(map, &tg);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_bad_obj, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // Targets declaring extra object missing from archive -> MissingEntry.
    let extra_x_sha256 = try_sha256(b"x")?;
    let extra_x_sha512 = try_sha512(b"x")?;
    let tg_extra_obj = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(raw) = map.get("trust/targets.json").cloned()
            && let Ok(mut tg) = TufTargetsMetadata::from_mcj1_bytes(&raw)
        {
            tg.targets.insert(
                format!("objects/sha256/{}", "f".repeat(64)),
                TargetFileDigest {
                    size: 1,
                    sha256: extra_x_sha256,
                    sha512: extra_x_sha512,
                },
            );
            resign_tuf_from_targets(map, &tg);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&tg_extra_obj, &base_policy, &mut sink),
        Err(BundleError::MissingEntry { .. })
    ));

    // Snapshot manifest digest mismatch -> DigestMismatch.
    let wrong_mf_sha256 = try_sha256(b"wrong-mf")?;
    let snap_bad_mf = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(sraw) = map.get("trust/snapshot.json").cloned()
            && let Ok(mut sn) = TufSnapshotMetadata::from_mcj1_bytes(&sraw)
        {
            sn.manifest_sha256 = wrong_mf_sha256;
            if let Ok(snb) = sn.to_mcj1_bytes() {
                let sn_s = find_signer(BundleRole::Snapshot);
                let ts_s = find_signer(BundleRole::Timestamp);
                if let Ok((sp, sb)) = sign_detached_file(
                    BundleRole::Snapshot,
                    &sn_s.key_id,
                    "trust/snapshot.json",
                    &snb,
                    suite,
                    &sn_s.signing_keys,
                    &crypto,
                ) {
                    map.insert("trust/snapshot.json".to_owned(), snb.clone());
                    map.insert(sp, sb);
                }
                if let Some(traw) = map.get("trust/timestamp.json").cloned()
                    && let Ok(mut ts) = TufTimestampMetadata::from_mcj1_bytes(&traw)
                    && let Ok(snb_h256) = try_sha256(&snb)
                    && let Ok(snb_h512) = try_sha512(&snb)
                {
                    ts.snapshot_size = snb.len() as u64;
                    ts.snapshot_sha256 = snb_h256;
                    ts.snapshot_sha512 = snb_h512;
                    if let Ok(tb) = ts.to_mcj1_bytes()
                        && let Ok((sp, sb)) = sign_detached_file(
                            BundleRole::Timestamp,
                            &ts_s.key_id,
                            "trust/timestamp.json",
                            &tb,
                            suite,
                            &ts_s.signing_keys,
                            &crypto,
                        )
                    {
                        map.insert("trust/timestamp.json".to_owned(), tb);
                        map.insert(sp, sb);
                    }
                }
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&snap_bad_mf, &base_policy, &mut sink),
        Err(BundleError::DigestMismatch { .. })
    ));

    // 7. Cross-tenant adoption hardening: invalid authority_key_id, mismatched key_id in map,
    //    and tampered canonical_subject fail closed with TenantBindingViolation.
    let (auth_spec, auth_sk) = make_keypair("adopt-k2", suite, "adopt2");
    let subj = encode_adoption_signing_subject(
        &t_alpha,
        &t_beta,
        "import-matrix-01",
        &exported.manifest_sha512,
    )?;
    let sig_env = sign_cosignature_envelope(
        SignatureDomain::TenantAuthorization,
        suite,
        &subj,
        &auth_sk,
        &crypto,
    )?;
    let valid_adopt = ForeignTenantAdoption {
        source_tenant_id: t_alpha.clone(),
        destination_tenant_id: t_beta.clone(),
        adopted_bundle_id: "import-matrix-01".to_owned(),
        authority_key_id: "adopt-k2".to_owned(),
        grant_execution_authority: false,
        preserve_provenance: true,
        signature_envelope: sig_env,
        exception_ref: None,
        assurance_label: None,
    };

    // Invalid authority_key_id ("BAD") rejected.
    let mut bad_akid_policy = sample_policy(t_beta.clone(), &fix2, &crypto);
    let mut bad_akid = valid_adopt.clone();
    bad_akid.authority_key_id = "BAD".to_owned();
    bad_akid_policy.adoption = Some(bad_akid);
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_akid_policy, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );

    // Authority key_id struct field disagrees with map key -> TenantBindingViolation.
    let mut bad_map_key = sample_policy(t_beta.clone(), &fix2, &crypto);
    bad_map_key.adoption_authority_keys.insert(
        "adopt-k2".to_owned(),
        AdoptionAuthorityKeySet {
            key_id: "different-key-id".to_owned(),
            suite,
            components: auth_spec.components.clone(),
        },
    );
    bad_map_key.adoption = Some(valid_adopt.clone());
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_map_key, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );

    // Tampered canonical_subject in adoption envelope -> TenantBindingViolation.
    let mut bad_subj_policy = sample_policy(t_beta.clone(), &fix2, &crypto);
    bad_subj_policy.adoption_authority_keys.insert(
        "adopt-k2".to_owned(),
        AdoptionAuthorityKeySet {
            key_id: "adopt-k2".to_owned(),
            suite,
            components: auth_spec.components,
        },
    );
    let mut bad_subj_adopt = valid_adopt;
    bad_subj_adopt.signature_envelope.canonical_subject = b"tampered-subject".to_vec();
    bad_subj_policy.adoption = Some(bad_subj_adopt);
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &bad_subj_policy, &mut sink),
        Err(BundleError::TenantBindingViolation)
    );

    // 8. Cross-tenant embedded evidence smuggling rejected with TenantBindingViolation.
    let ev_fix = build_fixture(ArtifactClass::EvidenceExport, 1, 1, 1, "ev-smuggle")?;
    let smuggled_ev_bundle = export_bundle(&ExportRequest {
        bundle_id: "ev-smuggle-01".to_owned(),
        artifact_class: ArtifactClass::EvidenceExport,
        tenant_id: t_beta.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![ev_fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::EvidenceRecord,
            // Evidence record carries t_alpha (`...0001`) while bundle manifest claims t_beta (`...0002`).
            data: sample_evidence_record_bytes(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &ev_fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let accept_ev = TestEvidenceVerifier { accept: true };
    let mut smuggle_policy = sample_policy(t_beta, &ev_fix, &crypto);
    smuggle_policy.evidence_verifier = Some(&accept_ev);
    assert_eq!(
        verify_and_import_bundle(
            &smuggled_ev_bundle.archive_bytes,
            &smuggle_policy,
            &mut sink
        ),
        Err(BundleError::TenantBindingViolation)
    );

    assert_eq!(sink.stage_calls, 0);
    Ok(())
}

fn sign_detached_for_role(
    fixture: &TestBundleFixture,
    role: BundleRole,
    target_path: &str,
    subject_bytes: &[u8],
    crypto: &DeterministicTestCrypto,
) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    let rk = fixture
        .signers
        .iter()
        .find(|s| s.role == role)
        .ok_or("missing role signer")?;
    let env = sign_cosignature_envelope(
        role.expected_domain(),
        rk.suite,
        subject_bytes,
        &rk.signing_keys,
        crypto,
    )?;
    let sig = DetachedSignatureFile {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        role,
        key_id: rk.key_id.clone(),
        target_path: target_path.to_owned(),
        suite: rk.suite,
        domain: role.expected_domain(),
        subject_sha256: env.subject_sha256,
        subject_sha512: env.subject_sha512,
        components: env.components,
        exception_ref: None,
        assurance_label: None,
        critical_extensions: Vec::new(),
    };
    let path = if role == BundleRole::Root {
        let ver_str = target_path
            .strip_prefix("trust/root/")
            .and_then(|s| s.strip_suffix(".json"))
            .ok_or("root target_path must be trust/root/<version>.json")?;
        format!("signatures/root/{ver_str}/{}.json", rk.key_id)
    } else {
        format!("signatures/{}/{}.json", role.as_str(), rk.key_id)
    };
    Ok((path, sig.to_mcj1_bytes()?))
}

fn replace_archive_entries(
    archive_bytes: &[u8],
    replacements: &[(&str, &[u8])],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let entries = read_mnb1_archive(archive_bytes, BundleLimits::DEFAULT)?;
    let mut map: BTreeMap<String, Vec<u8>> =
        entries.into_iter().map(|e| (e.path, e.content)).collect();
    for (path, bytes) in replacements {
        map.insert((*path).to_owned(), bytes.to_vec());
    }
    let refs: Vec<(&str, &[u8])> = map
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    Ok(write_mnb1_archive(refs, BundleLimits::DEFAULT)?)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers exact boundary limits, single-field hash/metadata mismatches, and root rotation trust-floor edges"
)]
fn import_exact_boundaries_and_single_field_mismatches() -> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("00000000-0000-4000-8000-000000000001")?;
    let t_beta = tenant("00000000-0000-4000-8000-000000000002")?;
    let t_gamma = tenant("00000000-0000-4000-8000-000000000003")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "imp-bound")?;
    let obj_payload = b"boundary-test-object-payload".to_vec();

    // 1. Exact clock skew, exact created_at == now + skew, exact max_manifest_objects,
    //    exact max_manifest_bytes, exact max_signature_file_bytes, and exact pinned last_*_version.
    let exported = export_bundle(&ExportRequest {
        bundle_id: "imp-bound-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH + MAX_CLOCK_SKEW_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: obj_payload.clone(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let exported_manifest = BundleManifest::from_mcj1_bytes(&exported.manifest_bytes)?;
    let raw_entries = read_mnb1_archive(&exported.archive_bytes, BundleLimits::DEFAULT)?;
    let entry_map: BTreeMap<String, Vec<u8>> = raw_entries
        .into_iter()
        .map(|e| (e.path, e.content))
        .collect();
    let manifest_len = entry_map
        .get("manifest.json")
        .ok_or("missing manifest.json")?
        .len() as u64;
    let max_sig_len = entry_map
        .iter()
        .filter(|(k, _)| k.starts_with("signatures/"))
        .map(|(_, v)| v.len() as u64)
        .max()
        .ok_or("missing signatures")?;

    let mut exact_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    exact_policy.max_clock_skew_secs = MAX_CLOCK_SKEW_SECS;
    exact_policy.limits.max_manifest_objects = exported_manifest.entries.len();
    exact_policy.limits.max_manifest_bytes = manifest_len;
    exact_policy.limits.max_signature_file_bytes = max_sig_len;
    let pinned_mut = exact_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?;
    pinned_mut.last_timestamp_version = 1;
    pinned_mut.last_timestamp_sha512 = Some(try_sha512(
        entry_map
            .get("trust/timestamp.json")
            .ok_or("missing timestamp")?,
    )?);
    pinned_mut.last_snapshot_version = 1;
    pinned_mut.last_snapshot_sha512 = Some(try_sha512(
        entry_map
            .get("trust/snapshot.json")
            .ok_or("missing snapshot")?,
    )?);
    pinned_mut.last_targets_version = 1;
    pinned_mut.last_targets_sha512 = Some(try_sha512(
        entry_map
            .get("trust/targets.json")
            .ok_or("missing targets")?,
    )?);

    let mut sink = RecordingSink::default();
    let imported = verify_and_import_bundle(&exported.archive_bytes, &exact_policy, &mut sink)?;
    assert_eq!(imported.timestamp_version(), 1);
    assert_eq!(imported.snapshot_version(), 1);
    assert_eq!(imported.targets_version(), 1);

    // 2. Exact single-object size boundary for TrustRoot, TrustTimestamp, TrustSnapshot,
    //    TrustTargets, and Object (plus +2 bytes rejection on Object).
    let obj_hex = try_sha256(&obj_payload)?.to_hex();
    let obj_path = format!("objects/sha256/{obj_hex}");
    for (entry_path, payload) in [
        ("trust/root/1.json", b"{}".as_slice()),
        ("trust/timestamp.json", b"{}".as_slice()),
        ("trust/snapshot.json", b"{}".as_slice()),
        ("trust/targets.json", b"{}".as_slice()),
        (obj_path.as_str(), b"12345678".as_slice()),
    ] {
        let single_archive = write_mnb1_archive([(entry_path, payload)], BundleLimits::DEFAULT)?;
        let mut p = sample_policy(t_alpha.clone(), &fix, &crypto);
        p.limits.max_single_object_bytes = payload.len() as u64;
        p.limits.max_manifest_bytes = 4096;
        p.limits.max_total_expanded_bytes = 128 * 1024;
        let mut s = RecordingSink::default();
        // Exact size must pass archive size admission and fail later on MissingEntry("manifest.json").
        assert_eq!(
            verify_and_import_bundle(&single_archive, &p, &mut s),
            Err(BundleError::MissingEntry {
                path: "manifest.json".to_owned(),
            })
        );
    }
    let over_obj_archive = write_mnb1_archive(
        [(obj_path.as_str(), b"1234567890".as_slice())],
        BundleLimits::DEFAULT,
    )?;
    let mut over_obj_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    over_obj_policy.limits.max_single_object_bytes = 8;
    over_obj_policy.limits.max_manifest_bytes = 4096;
    over_obj_policy.limits.max_total_expanded_bytes = 128 * 1024;
    let mut s_fail = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&over_obj_archive, &over_obj_policy, &mut s_fail),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    // 3. Detached signature path/metadata mismatch: role only vs key_id only.
    let (ts_sig_path, ts_sig_bytes) = sign_detached_for_role(
        &fix,
        BundleRole::Timestamp,
        "trust/timestamp.json",
        b"{}",
        &crypto,
    )?;
    let mut sig_wrong_role = DetachedSignatureFile::from_mcj1_bytes(&ts_sig_bytes)?;
    sig_wrong_role.role = BundleRole::Snapshot;
    let arch_wrong_role = write_mnb1_archive(
        [(
            ts_sig_path.as_str(),
            sig_wrong_role.to_mcj1_bytes()?.as_slice(),
        )],
        BundleLimits::DEFAULT,
    )?;
    assert_eq!(
        verify_and_import_bundle(
            &arch_wrong_role,
            &sample_policy(t_alpha.clone(), &fix, &crypto),
            &mut s_fail
        ),
        Err(BundleError::TrustChainInvalid {
            detail: "detached signature file role or key_id disagrees with path",
        })
    );
    let mut sig_wrong_key = DetachedSignatureFile::from_mcj1_bytes(&ts_sig_bytes)?;
    sig_wrong_key.key_id = "other-key".to_owned();
    let arch_wrong_key = write_mnb1_archive(
        [(
            ts_sig_path.as_str(),
            sig_wrong_key.to_mcj1_bytes()?.as_slice(),
        )],
        BundleLimits::DEFAULT,
    )?;
    assert_eq!(
        verify_and_import_bundle(
            &arch_wrong_key,
            &sample_policy(t_alpha.clone(), &fix, &crypto),
            &mut s_fail
        ),
        Err(BundleError::TrustChainInvalid {
            detail: "detached signature file role or key_id disagrees with path",
        })
    );

    // 4. Manifest entry sha512-only mismatch (sha256 stays valid).
    let mut bad_m = exported_manifest.clone();
    bad_m.entries[0].sha512 = try_sha512(b"different-sha512")?;
    let bad_m_bytes = bad_m.to_mcj1_bytes()?;
    let arch_bad_m512 =
        replace_archive_entries(&exported.archive_bytes, &[("manifest.json", &bad_m_bytes)])?;
    assert!(matches!(
        verify_and_import_bundle(&arch_bad_m512, &exact_policy, &mut s_fail),
        Err(BundleError::DigestMismatch { .. })
    ));

    // 5. Rotated root artifact_class-only mismatch and version-only mismatch.
    let mut wrong_class_v2 = fix.root.clone();
    wrong_class_v2.version = 2;
    wrong_class_v2.artifact_class = ArtifactClass::EvidenceExport;
    let wrong_class_bytes = wrong_class_v2.to_mcj1_bytes()?;
    let mut m_v2 = exported_manifest.clone();
    m_v2.entries.push(ManifestEntry {
        path: "trust/root/2.json".to_owned(),
        size: wrong_class_bytes.len() as u64,
        sha256: try_sha256(&wrong_class_bytes)?,
        sha512: try_sha512(&wrong_class_bytes)?,
        content_kind: EntryContentKind::TrustRoot,
        extra_fields: BTreeMap::new(),
    });
    m_v2.entries.sort_by(|a, b| a.path.cmp(&b.path));
    let arch_wrong_class = replace_archive_entries(
        &exported.archive_bytes,
        &[
            ("manifest.json", &m_v2.to_mcj1_bytes()?),
            ("trust/root/2.json", &wrong_class_bytes),
        ],
    )?;
    let mut skew_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    skew_policy.max_clock_skew_secs = MAX_CLOCK_SKEW_SECS;
    assert_eq!(
        verify_and_import_bundle(&arch_wrong_class, &skew_policy, &mut s_fail),
        Err(BundleError::TrustChainInvalid {
            detail: "rotated TUF root version or artifact_class mismatch",
        })
    );

    let mut wrong_ver_v2 = fix.root.clone();
    wrong_ver_v2.version = 3;
    let wrong_ver_bytes = wrong_ver_v2.to_mcj1_bytes()?;
    let mut m_v3 = exported_manifest.clone();
    m_v3.entries.push(ManifestEntry {
        path: "trust/root/2.json".to_owned(),
        size: wrong_ver_bytes.len() as u64,
        sha256: try_sha256(&wrong_ver_bytes)?,
        sha512: try_sha512(&wrong_ver_bytes)?,
        content_kind: EntryContentKind::TrustRoot,
        extra_fields: BTreeMap::new(),
    });
    m_v3.entries.sort_by(|a, b| a.path.cmp(&b.path));
    let arch_wrong_ver = replace_archive_entries(
        &exported.archive_bytes,
        &[
            ("manifest.json", &m_v3.to_mcj1_bytes()?),
            ("trust/root/2.json", &wrong_ver_bytes),
        ],
    )?;
    assert_eq!(
        verify_and_import_bundle(&arch_wrong_ver, &skew_policy, &mut s_fail),
        Err(BundleError::TrustChainInvalid {
            detail: "rotated TUF root version or artifact_class mismatch",
        })
    );

    // 6. Root rotation with equal revocation_epoch & equal trust_floor_epoch (with local floor
    //    checkpoint pinned to v2) succeeds, while skipping trust_floor_epoch (1 -> 3) fails with
    //    EpochJumpNotPermitted.
    let fix_v1_same = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "imp-bound-v1-same")?;
    let fix_v2_same = build_fixture(ArtifactClass::PolicyBundle, 2, 1, 1, "imp-bound-v2-same")?;
    let mut cross_signers: Vec<RoleSigningKey> = fix_v1_same
        .signers
        .into_iter()
        .filter(|s| s.role == BundleRole::Root)
        .collect();
    cross_signers.extend(fix_v2_same.signers);
    let rot_same_bundle = export_bundle(&ExportRequest {
        bundle_id: "imp-rot-same".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix_v1_same.root.clone(), fix_v2_same.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: obj_payload.clone(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &cross_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let mut same_floor_policy = sample_policy(
        t_alpha.clone(),
        &TestBundleFixture {
            root: fix_v1_same.root,
            root_sha512: fix_v1_same.root_sha512,
            signers: Vec::new(),
        },
        &crypto,
    );
    same_floor_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: fix_v1_same.root_sha512,
    });
    let mut s_rot = RecordingSink::default();
    let rot_ok = verify_and_import_bundle(
        &rot_same_bundle.archive_bytes,
        &same_floor_policy,
        &mut s_rot,
    )?;
    assert_eq!(rot_ok.active_root().version, 2);
    assert_eq!(*rot_ok.active_root_sha512(), fix_v2_same.root_sha512);
    assert_eq!(
        *rot_ok.final_floor_checkpoint(),
        FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: fix_v2_same.root_sha512,
        }
    );

    // Divergent local floor digest at pinned v1 epoch 1 must still fail closed even when
    // rotating across equal epoch (v1 -> v2).
    let mut divergent_local_policy = same_floor_policy;
    divergent_local_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: fix_v2_same.root_sha512,
    });
    assert_eq!(
        verify_and_import_bundle(
            &rot_same_bundle.archive_bytes,
            &divergent_local_policy,
            &mut s_fail,
        ),
        Err(BundleError::TrustChainInvalid {
            detail: "active root digest diverges from local trust-floor checkpoint at same epoch",
        })
    );
    assert_eq!(s_fail.stage_calls, 0);

    let fix_v1_jump = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "imp-bound-v1-jump")?;
    let fix_v2_jump = build_fixture(ArtifactClass::PolicyBundle, 2, 3, 1, "imp-bound-v2-jump")?;
    let mut jump_signers: Vec<RoleSigningKey> = fix_v1_jump
        .signers
        .into_iter()
        .filter(|s| s.role == BundleRole::Root)
        .collect();
    jump_signers.extend(fix_v2_jump.signers);
    let rot_jump_bundle = export_bundle(&ExportRequest {
        bundle_id: "imp-rot-jump".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix_v1_jump.root.clone(), fix_v2_jump.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: obj_payload.clone(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &jump_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let mut jump_floor_policy = sample_policy(
        t_alpha.clone(),
        &TestBundleFixture {
            root: fix_v1_jump.root,
            root_sha512: fix_v1_jump.root_sha512,
            signers: Vec::new(),
        },
        &crypto,
    );
    jump_floor_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: fix_v1_jump.root_sha512,
    });
    assert_eq!(
        verify_and_import_bundle(
            &rot_jump_bundle.archive_bytes,
            &jump_floor_policy,
            &mut s_fail
        ),
        Err(BundleError::TrustFloor(
            KernelError::EpochJumpNotPermitted {
                expected: 2,
                candidate: 3,
            }
        ))
    );

    // 7. Single-hash mismatches in timestamp->snapshot, snapshot->targets, and targets->object.
    let ts_orig = TufTimestampMetadata::from_mcj1_bytes(
        entry_map
            .get("trust/timestamp.json")
            .ok_or("missing timestamp")?,
    )?;
    let snap_orig = TufSnapshotMetadata::from_mcj1_bytes(
        entry_map
            .get("trust/snapshot.json")
            .ok_or("missing snapshot")?,
    )?;
    let targets_orig = TufTargetsMetadata::from_mcj1_bytes(
        entry_map
            .get("trust/targets.json")
            .ok_or("missing targets")?,
    )?;

    // 7a. Timestamp snapshot_sha256 only / snapshot_sha512 only.
    let mut fresh_digest_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    fresh_digest_policy.max_clock_skew_secs = MAX_CLOCK_SKEW_SECS;
    for tamper_sha512 in [false, true] {
        let mut ts = ts_orig.clone();
        if tamper_sha512 {
            ts.snapshot_sha512 = try_sha512(b"bad-snap-512")?;
        } else {
            ts.snapshot_sha256 = try_sha256(b"bad-snap-256")?;
        }
        let ts_bytes = ts.to_mcj1_bytes()?;
        let (ts_sp, ts_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Timestamp,
            "trust/timestamp.json",
            &ts_bytes,
            &crypto,
        )?;
        let arch = replace_archive_entries(
            &exported.archive_bytes,
            &[
                ("trust/timestamp.json", &ts_bytes),
                (ts_sp.as_str(), &ts_sb),
            ],
        )?;
        assert_eq!(
            verify_and_import_bundle(&arch, &fresh_digest_policy, &mut s_fail),
            Err(BundleError::DigestMismatch {
                path: "trust/snapshot.json".to_owned(),
            })
        );
    }

    // 7b. Snapshot targets_sha256 only / targets_sha512 only.
    for tamper_sha512 in [false, true] {
        let mut snap = snap_orig.clone();
        if tamper_sha512 {
            snap.targets_sha512 = try_sha512(b"bad-tgt-512")?;
        } else {
            snap.targets_sha256 = try_sha256(b"bad-tgt-256")?;
        }
        let snap_bytes = snap.to_mcj1_bytes()?;
        let (snap_sp, snap_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Snapshot,
            "trust/snapshot.json",
            &snap_bytes,
            &crypto,
        )?;
        let mut ts = ts_orig.clone();
        ts.snapshot_size = snap_bytes.len() as u64;
        ts.snapshot_sha256 = try_sha256(&snap_bytes)?;
        ts.snapshot_sha512 = try_sha512(&snap_bytes)?;
        let ts_bytes = ts.to_mcj1_bytes()?;
        let (ts_sp, ts_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Timestamp,
            "trust/timestamp.json",
            &ts_bytes,
            &crypto,
        )?;
        let arch = replace_archive_entries(
            &exported.archive_bytes,
            &[
                ("trust/snapshot.json", &snap_bytes),
                (snap_sp.as_str(), &snap_sb),
                ("trust/timestamp.json", &ts_bytes),
                (ts_sp.as_str(), &ts_sb),
            ],
        )?;
        assert_eq!(
            verify_and_import_bundle(&arch, &fresh_digest_policy, &mut s_fail),
            Err(BundleError::DigestMismatch {
                path: "trust/targets.json".to_owned(),
            })
        );
    }

    // 7c. Targets object sha256 only / sha512 only.
    for tamper_sha512 in [false, true] {
        let mut targets = targets_orig.clone();
        let td = targets
            .targets
            .get_mut(&obj_path)
            .ok_or("missing object target")?;
        if tamper_sha512 {
            td.sha512 = try_sha512(b"bad-obj-512")?;
        } else {
            td.sha256 = try_sha256(b"bad-obj-256")?;
        }
        let tgt_bytes = targets.to_mcj1_bytes()?;
        let (tgt_sp, tgt_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Targets,
            "trust/targets.json",
            &tgt_bytes,
            &crypto,
        )?;
        let mut snap = snap_orig.clone();
        snap.targets_size = tgt_bytes.len() as u64;
        snap.targets_sha256 = try_sha256(&tgt_bytes)?;
        snap.targets_sha512 = try_sha512(&tgt_bytes)?;
        let snap_bytes = snap.to_mcj1_bytes()?;
        let (snap_sp, snap_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Snapshot,
            "trust/snapshot.json",
            &snap_bytes,
            &crypto,
        )?;
        let mut ts = ts_orig.clone();
        ts.snapshot_size = snap_bytes.len() as u64;
        ts.snapshot_sha256 = try_sha256(&snap_bytes)?;
        ts.snapshot_sha512 = try_sha512(&snap_bytes)?;
        let ts_bytes = ts.to_mcj1_bytes()?;
        let (ts_sp, ts_sb) = sign_detached_for_role(
            &fix,
            BundleRole::Timestamp,
            "trust/timestamp.json",
            &ts_bytes,
            &crypto,
        )?;
        let arch = replace_archive_entries(
            &exported.archive_bytes,
            &[
                ("trust/targets.json", &tgt_bytes),
                (tgt_sp.as_str(), &tgt_sb),
                ("trust/snapshot.json", &snap_bytes),
                (snap_sp.as_str(), &snap_sb),
                ("trust/timestamp.json", &ts_bytes),
                (ts_sp.as_str(), &ts_sb),
            ],
        )?;
        assert!(matches!(
            verify_and_import_bundle(&arch, &fresh_digest_policy, &mut s_fail),
            Err(BundleError::DigestMismatch { path }) if path.starts_with("objects/sha256/")
        ));
    }

    // 7d. Manifest entry sha256-only and sha512-only mismatches (manifest dual-hash guard).
    for tamper_sha512 in [false, true] {
        let mut m = exported_manifest.clone();
        let entry = m
            .entries
            .iter_mut()
            .find(|e| e.path == obj_path)
            .ok_or("missing object manifest entry")?;
        if tamper_sha512 {
            entry.sha512 = try_sha512(b"bad-manifest-entry-512")?;
        } else {
            entry.sha256 = try_sha256(b"bad-manifest-entry-256")?;
        }
        let m_bytes = m.to_mcj1_bytes()?;
        let arch =
            replace_archive_entries(&exported.archive_bytes, &[("manifest.json", &m_bytes)])?;
        assert!(matches!(
            verify_and_import_bundle(&arch, &exact_policy, &mut s_fail),
            Err(BundleError::DigestMismatch { path }) if path.starts_with("objects/sha256/")
        ));
    }

    // 8. Adoption single-field mismatches with validly-signed adoption envelopes (so only
    // the tenant/bundle binding guard rejects replayed authorizations).
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (auth_spec, auth_sk) = make_keypair("adopt-k3", suite, "adopt-k3-seed");
    let make_signed_adoption = |src: TenantId,
                                dst: TenantId,
                                bid: String|
     -> Result<ForeignTenantAdoption, Box<dyn std::error::Error>> {
        let subject = encode_adoption_signing_subject(&src, &dst, &bid, &exported.manifest_sha512)?;
        let env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            suite,
            &subject,
            &auth_sk,
            &crypto,
        )?;
        Ok(ForeignTenantAdoption {
            source_tenant_id: src,
            destination_tenant_id: dst,
            adopted_bundle_id: bid,
            authority_key_id: "adopt-k3".to_owned(),
            signature_envelope: env,
            exception_ref: None,
            assurance_label: None,
            preserve_provenance: true,
            grant_execution_authority: false,
        })
    };
    let make_adopt_policy = |adopt: ForeignTenantAdoption| {
        let mut p = sample_policy(t_beta.clone(), &fix, &crypto);
        p.max_clock_skew_secs = MAX_CLOCK_SKEW_SECS;
        p.adoption_authority_keys.insert(
            "adopt-k3".to_owned(),
            AdoptionAuthorityKeySet {
                key_id: "adopt-k3".to_owned(),
                suite,
                components: auth_spec.components.clone(),
            },
        );
        p.adoption = Some(adopt);
        p
    };
    let bad_src = make_signed_adoption(
        t_gamma.clone(),
        t_beta.clone(),
        exported_manifest.bundle_id.clone(),
    )?;
    assert_eq!(
        verify_and_import_bundle(
            &exported.archive_bytes,
            &make_adopt_policy(bad_src),
            &mut s_fail
        ),
        Err(BundleError::TenantBindingViolation)
    );
    let bad_dst = make_signed_adoption(
        t_alpha.clone(),
        t_gamma,
        exported_manifest.bundle_id.clone(),
    )?;
    assert_eq!(
        verify_and_import_bundle(
            &exported.archive_bytes,
            &make_adopt_policy(bad_dst),
            &mut s_fail
        ),
        Err(BundleError::TenantBindingViolation)
    );
    let bad_bid = make_signed_adoption(t_alpha, t_beta.clone(), "different-bundle-id".to_owned())?;
    assert_eq!(
        verify_and_import_bundle(
            &exported.archive_bytes,
            &make_adopt_policy(bad_bid),
            &mut s_fail
        ),
        Err(BundleError::TenantBindingViolation)
    );

    assert_eq!(s_fail.stage_calls, 0);
    Ok(())
}

#[test]
fn governance_witness_binding_fails_closed_without_verified_selection_or_exception()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let t_beta = tenant("01941000-0000-7000-8000-000000000002")?;
    let mut fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "gov-witness")?;

    // 1. Non-genesis crypto_profile_epoch with crypto_selection_ref must fail closed when no
    //    VerifiedProfileSelection witness is supplied in ImportPolicy.
    let sel_req = ExportRequest {
        bundle_id: "bundle-gov-sel-001".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 1,
        crypto_selection_ref: Some(try_sha512(b"unverified-profile-selection-record")?),
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"gov-selection-object".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    };
    let sel_exported = export_bundle(&sel_req)?;
    let policy_alpha = sample_policy(t_alpha.clone(), &fix, &crypto);
    let mut sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&sel_exported.archive_bytes, &policy_alpha, &mut sink),
        Err(BundleError::TrustChainInvalid {
            detail: "manifest crypto_selection_ref disagrees with verified profile selection",
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // 2. Cross-tenant adoption carrying exception_ref must fail closed when no matching
    //    VerifiedProfileException witness is supplied.
    let base_req = ExportRequest {
        bundle_id: "bundle-gov-adopt-001".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"gov-adopt-object".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    };
    let base_exported = export_bundle(&base_req)?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (auth_spec, auth_sk) = make_keypair("adopt-gov", suite, "adopt-gov-seed");
    let subject = encode_adoption_signing_subject(
        &t_alpha,
        &t_beta,
        "bundle-gov-adopt-001",
        &base_exported.manifest_sha512,
    )?;
    let env = sign_cosignature_envelope(
        SignatureDomain::TenantAuthorization,
        suite,
        &subject,
        &auth_sk,
        &crypto,
    )?;
    let mut adopt_policy = sample_policy(t_beta.clone(), &fix, &crypto);
    adopt_policy.adoption_authority_keys.insert(
        "adopt-gov".to_owned(),
        AdoptionAuthorityKeySet {
            key_id: "adopt-gov".to_owned(),
            suite,
            components: auth_spec.components,
        },
    );
    adopt_policy.adoption = Some(ForeignTenantAdoption {
        source_tenant_id: t_alpha.clone(),
        destination_tenant_id: t_beta,
        adopted_bundle_id: "bundle-gov-adopt-001".to_owned(),
        authority_key_id: "adopt-gov".to_owned(),
        grant_execution_authority: false,
        preserve_provenance: true,
        signature_envelope: env,
        exception_ref: Some(try_sha512(b"unverified-adoption-exception")?),
        assurance_label: None,
    });
    assert_eq!(
        verify_and_import_bundle(&base_exported.archive_bytes, &adopt_policy, &mut sink),
        Err(BundleError::TrustChainInvalid {
            detail: "signature exception_ref missing matching verified profile exception",
        })
    );
    assert_eq!(sink.stage_calls, 0);

    // 3. Detached TUF signature carrying exception_ref must fail closed when no matching
    //    VerifiedProfileException witness is supplied.
    for s in &mut fix.signers {
        if s.role == BundleRole::Timestamp {
            s.exception_ref = Some(try_sha512(b"unverified-timestamp-exception")?);
        }
    }
    let exc_req = ExportRequest {
        bundle_id: "bundle-gov-exc-001".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha,
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"gov-exception-object".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    };
    let exc_exported = export_bundle(&exc_req)?;
    assert_eq!(
        verify_and_import_bundle(&exc_exported.archive_bytes, &policy_alpha, &mut sink),
        Err(BundleError::TrustChainInvalid {
            detail: "signature exception_ref missing matching verified profile exception",
        })
    );
    assert_eq!(sink.stage_calls, 0);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies non-canonical MCJ-1 rejection, versioned root sig path binding, and same-version TUF anti-equivocation across all metadata roles"
)]
fn rejects_non_canonical_mcj1_path_mismatches_and_same_version_tuf_equivocation()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "canon-eq")?;

    let exported = export_bundle(&ExportRequest {
        bundle_id: "canon-eq-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 2,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 2,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 2,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"canon-object-v1".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let base_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    let mut ok_sink = RecordingSink::default();
    let imported = verify_and_import_bundle(&exported.archive_bytes, &base_policy, &mut ok_sink)?;

    // 1. Non-canonical MCJ-1 whitespace on manifest.json or any detached signature fails closed.
    let non_canon_manifest = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.get_mut("manifest.json") {
            bytes.push(b'\n');
        }
    })?;
    let mut bad_sink = RecordingSink::default();
    assert!(matches!(
        verify_and_import_bundle(&non_canon_manifest, &base_policy, &mut bad_sink),
        Err(BundleError::SchemaViolation {
            detail: "metadata bytes are not canonical MCJ-1",
        })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    let non_canon_sig = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.get_mut("signatures/timestamp/timestamp-k1-canon-eq.json") {
            bytes.push(b' ');
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&non_canon_sig, &base_policy, &mut bad_sink),
        Err(BundleError::SchemaViolation {
            detail: "metadata bytes are not canonical MCJ-1",
        })
    ));

    // 2. Unversioned root signature path fails path confinement; version mismatch fails trust chain.
    let unversioned_root_sig = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.remove("signatures/root/1/root-k1-canon-eq.json") {
            map.insert("signatures/root/root-k1-canon-eq.json".to_owned(), bytes);
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&unversioned_root_sig, &base_policy, &mut bad_sink),
        Err(BundleError::InvalidEntryPath { .. })
    ));

    let wrong_root_sig_ver = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.remove("signatures/root/1/root-k1-canon-eq.json") {
            map.insert("signatures/root/2/root-k1-canon-eq.json".to_owned(), bytes);
        }
    })?;
    assert_eq!(
        verify_and_import_bundle(&wrong_root_sig_ver, &base_policy, &mut bad_sink),
        Err(BundleError::TrustChainInvalid {
            detail: "detached signature path disagrees with target_path",
        })
    );

    let wrong_ts_target = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.get_mut("signatures/timestamp/timestamp-k1-canon-eq.json")
            && let Ok(mut sig) = DetachedSignatureFile::from_mcj1_bytes(bytes)
        {
            sig.target_path = "trust/snapshot.json".to_owned();
            if let Ok(rewritten) = sig.to_mcj1_bytes() {
                *bytes = rewritten;
            }
        }
    })?;
    assert_eq!(
        verify_and_import_bundle(&wrong_ts_target, &base_policy, &mut bad_sink),
        Err(BundleError::TrustChainInvalid {
            detail: "detached signature path disagrees with target_path",
        })
    );

    // 3. Same-version TUF metadata equivocation and pinned digest invariants.
    let mut exact_reimport_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    if let Some(pin) = exact_reimport_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.last_timestamp_version = imported.timestamp_version();
        pin.last_timestamp_sha512 = Some(*imported.timestamp_sha512());
        pin.last_snapshot_version = imported.snapshot_version();
        pin.last_snapshot_sha512 = Some(*imported.snapshot_sha512());
        pin.last_targets_version = imported.targets_version();
        pin.last_targets_sha512 = Some(*imported.targets_sha512());
    }
    let mut reimport_sink = RecordingSink::default();
    assert!(
        verify_and_import_bundle(
            &exported.archive_bytes,
            &exact_reimport_policy,
            &mut reimport_sink
        )
        .is_ok()
    );

    let bogus_digest = try_sha512(b"divergent-tuf-metadata-same-version")?;
    // Timestamp equivocation.
    let mut eq_ts = exact_reimport_policy.clone_for_test(&fix, t_alpha.clone(), &crypto);
    if let Some(pin) = eq_ts.pinned_roots.get_mut(&ArtifactClass::PolicyBundle) {
        pin.last_timestamp_version = imported.timestamp_version();
        pin.last_timestamp_sha512 = Some(bogus_digest);
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &eq_ts, &mut bad_sink),
        Err(BundleError::MonotonicityViolation {
            detail: "TUF timestamp equivocation: same version with divergent digest",
        })
    );

    // Snapshot equivocation.
    let mut eq_sn = sample_policy(t_alpha.clone(), &fix, &crypto);
    if let Some(pin) = eq_sn.pinned_roots.get_mut(&ArtifactClass::PolicyBundle) {
        pin.last_timestamp_version = imported.timestamp_version();
        pin.last_timestamp_sha512 = Some(*imported.timestamp_sha512());
        pin.last_snapshot_version = imported.snapshot_version();
        pin.last_snapshot_sha512 = Some(bogus_digest);
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &eq_sn, &mut bad_sink),
        Err(BundleError::MonotonicityViolation {
            detail: "TUF snapshot equivocation: same version with divergent digest",
        })
    );

    // Targets equivocation.
    let mut eq_tg = sample_policy(t_alpha.clone(), &fix, &crypto);
    if let Some(pin) = eq_tg.pinned_roots.get_mut(&ArtifactClass::PolicyBundle) {
        pin.last_timestamp_version = imported.timestamp_version();
        pin.last_timestamp_sha512 = Some(*imported.timestamp_sha512());
        pin.last_snapshot_version = imported.snapshot_version();
        pin.last_snapshot_sha512 = Some(*imported.snapshot_sha512());
        pin.last_targets_version = imported.targets_version();
        pin.last_targets_sha512 = Some(bogus_digest);
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &eq_tg, &mut bad_sink),
        Err(BundleError::MonotonicityViolation {
            detail: "TUF targets equivocation: same version with divergent digest",
        })
    );

    // Missing pinned digest for non-zero version and unexpected digest for version 0 fail closed.
    let mut missing_pin_digest = sample_policy(t_alpha.clone(), &fix, &crypto);
    if let Some(pin) = missing_pin_digest
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.last_timestamp_version = 2;
        pin.last_timestamp_sha512 = None;
    }
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &missing_pin_digest, &mut bad_sink),
        Err(BundleError::TrustChainInvalid {
            detail: "pinned trust root missing digest for non-zero last_timestamp_version",
        })
    );

    let mut unexpected_pin_digest = sample_policy(t_alpha, &fix, &crypto);
    if let Some(pin) = unexpected_pin_digest
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
    {
        pin.last_timestamp_version = 0;
        pin.last_timestamp_sha512 = Some(bogus_digest);
    }
    assert_eq!(
        verify_and_import_bundle(
            &exported.archive_bytes,
            &unexpected_pin_digest,
            &mut bad_sink
        ),
        Err(BundleError::TrustChainInvalid {
            detail: "pinned trust root carries digest for zero last_timestamp_version",
        })
    );
    assert_eq!(bad_sink.stage_calls, 0);
    Ok(())
}

trait PolicyTestExt<'a> {
    fn clone_for_test(
        &self,
        fix: &TestBundleFixture,
        dest: TenantId,
        verifier: &'a DeterministicTestCrypto,
    ) -> ImportPolicy<'a>;
}

impl<'a> PolicyTestExt<'a> for ImportPolicy<'a> {
    fn clone_for_test(
        &self,
        fix: &TestBundleFixture,
        dest: TenantId,
        verifier: &'a DeterministicTestCrypto,
    ) -> ImportPolicy<'a> {
        sample_policy(dest, fix, verifier)
    }
}

#[test]
fn enforces_policy_crypto_profile_epoch_floor_and_zero_copy_staging()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "zc-pol")?;
    let exported = export_bundle(&ExportRequest {
        bundle_id: "zc-pol-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"zero-copy-staged-object".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::with_caller_quota_override(
            BundleLimits {
                max_manifest_objects: 128,
                max_total_expanded_bytes: 1024 * 1024,
                max_single_object_bytes: 256 * 1024,
                max_manifest_bytes: 128 * 1024,
                max_nesting_depth: 32,
                max_path_bytes: 240,
                max_detached_signatures: 32,
                max_signature_file_bytes: 64 * 1024,
            },
            2 * 1024 * 1024,
        )?,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    // 1. Policy expected_crypto_profile mismatch fails closed.
    let mut wrong_profile = sample_policy(t_alpha.clone(), &fix, &crypto);
    wrong_profile.expected_crypto_profile = Some(CryptoProfile::Cnsa2_0);
    let mut bad_sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &wrong_profile, &mut bad_sink),
        Err(BundleError::TrustChainInvalid {
            detail: "manifest crypto_profile disagrees with import policy",
        })
    );
    assert_eq!(bad_sink.stage_calls, 0);

    // 2. Policy min_crypto_profile_epoch regression fails closed.
    let mut higher_epoch = sample_policy(t_alpha.clone(), &fix, &crypto);
    higher_epoch.min_crypto_profile_epoch = 1;
    assert_eq!(
        verify_and_import_bundle(&exported.archive_bytes, &higher_epoch, &mut bad_sink),
        Err(BundleError::MonotonicityViolation {
            detail: "manifest crypto_profile_epoch regressed below import policy minimum",
        })
    );
    assert_eq!(bad_sink.stage_calls, 0);

    // 3. Matching expected_crypto_profile + zero-copy borrowed staging verification.
    struct ZeroCopySink {
        archive_start: usize,
        archive_end: usize,
        verified_zero_copy: bool,
    }
    impl BundleImportSink for ZeroCopySink {
        type StagedToken = ();

        fn stage_bundle(
            &mut self,
            payload: &StagedBundlePayload<'_>,
        ) -> Result<Self::StagedToken, &'static str> {
            let in_bounds = |slice: &[u8]| -> bool {
                let start = slice.as_ptr() as usize;
                let end = start + slice.len();
                start >= self.archive_start && end <= self.archive_end
            };
            if !in_bounds(payload.manifest_bytes)
                || !in_bounds(payload.active_root_bytes)
                || !payload.objects.values().all(|v| in_bounds(v))
            {
                return Err("staged slice was not zero-copy borrowed from archive");
            }
            self.verified_zero_copy = true;
            Ok(())
        }

        fn fsync_staged(&mut self, _token: &Self::StagedToken) -> Result<(), &'static str> {
            Ok(())
        }

        fn commit_staged(
            &mut self,
            _token: Self::StagedToken,
        ) -> Result<(), (&'static str, Self::StagedToken)> {
            Ok(())
        }

        fn abort_staged(&mut self, _token: Self::StagedToken) {}
    }

    let mut matching_policy = sample_policy(t_alpha, &fix, &crypto);
    matching_policy.expected_crypto_profile = Some(CryptoProfile::HybridDefenseInDepth);
    matching_policy.min_crypto_profile_epoch = 0;
    let start = exported.archive_bytes.as_ptr() as usize;
    let end = start + exported.archive_bytes.len();
    let mut zc_sink = ZeroCopySink {
        archive_start: start,
        archive_end: end,
        verified_zero_copy: false,
    };
    let _plan = verify_and_import_bundle(&exported.archive_bytes, &matching_policy, &mut zc_sink)?;
    assert!(zc_sink.verified_zero_copy);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies multi-hop 1->2->3 export/import with threshold-2 key reuse across hops, historical sig corruption/stray rejection, and non-contiguous root chain rejection"
)]
fn multihop_threshold_2_key_reuse_and_historical_signature_integrity()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let (rk1_spec, rk1_sk) = make_keypair("rk-1", suite, "mh2-rk1");
    let (rk2_spec, rk2_sk) = make_keypair("rk-2", suite, "mh2-rk2");
    let (rk3_spec, rk3_sk) = make_keypair("rk-3", suite, "mh2-rk3");
    let (ts_spec, ts_sk) = make_keypair("ts-mh", suite, "mh2-ts");
    let (sn_spec, sn_sk) = make_keypair("sn-mh", suite, "mh2-sn");
    let (tg_spec, tg_sk) = make_keypair("tg-mh", suite, "mh2-tg");
    let (mf_spec, mf_sk) = make_keypair("mf-mh", suite, "mh2-mf");

    let build_root =
        |version: u64, threshold: usize, root_keys: Vec<(&str, &TufKeySpec)>| -> TufRootMetadata {
            let mut keys = BTreeMap::new();
            let mut root_ids = Vec::new();
            for (id, spec) in root_keys {
                root_ids.push(id.to_owned());
                keys.insert(id.to_owned(), spec.clone());
            }
            keys.insert("ts-mh".to_owned(), ts_spec.clone());
            keys.insert("sn-mh".to_owned(), sn_spec.clone());
            keys.insert("tg-mh".to_owned(), tg_spec.clone());
            keys.insert("mf-mh".to_owned(), mf_spec.clone());
            let mut roles = BTreeMap::new();
            roles.insert(
                BundleRole::Root,
                TufRoleSpec {
                    threshold,
                    key_ids: root_ids,
                },
            );
            roles.insert(
                BundleRole::Timestamp,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["ts-mh".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Snapshot,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["sn-mh".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Targets,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["tg-mh".to_owned()],
                },
            );
            roles.insert(
                BundleRole::Manifest,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["mf-mh".to_owned()],
                },
            );
            TufRootMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version,
                artifact_class: ArtifactClass::TrustUpdate,
                expires_at_epoch_secs: EXPIRES_EPOCH,
                trust_floor_epoch: version,
                revocation_epoch: version,
                keys,
                roles,
                critical_extensions: Vec::new(),
            }
        };

    // v1: [rk-1] (threshold 1)
    // v2: [rk-1, rk-2] (threshold 2 -> rk-1 is reused across v1, v2, AND cross-signs v3!)
    // v3: [rk-2, rk-3] (threshold 2 -> rk-2 is reused across v2 and v3!)
    let r1 = build_root(1, 1, vec![("rk-1", &rk1_spec)]);
    let r2 = build_root(2, 2, vec![("rk-1", &rk1_spec), ("rk-2", &rk2_spec)]);
    let r3 = build_root(3, 2, vec![("rk-2", &rk2_spec), ("rk-3", &rk3_spec)]);

    let signers = vec![
        RoleSigningKey {
            role: BundleRole::Root,
            key_id: "rk-1".to_owned(),
            suite,
            signing_keys: rk1_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Root,
            key_id: "rk-2".to_owned(),
            suite,
            signing_keys: rk2_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Root,
            key_id: "rk-3".to_owned(),
            suite,
            signing_keys: rk3_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Timestamp,
            key_id: "ts-mh".to_owned(),
            suite,
            signing_keys: ts_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Snapshot,
            key_id: "sn-mh".to_owned(),
            suite,
            signing_keys: sn_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Targets,
            key_id: "tg-mh".to_owned(),
            suite,
            signing_keys: tg_sk,
            exception_ref: None,
            assurance_label: None,
        },
        RoleSigningKey {
            role: BundleRole::Manifest,
            key_id: "mf-mh".to_owned(),
            suite,
            signing_keys: mf_sk,
            exception_ref: None,
            assurance_label: None,
        },
    ];

    // Exceeding max_detached_signatures across multi-hop root signatures fails closed.
    let mut tight_sig_limits = BundleLimits::DEFAULT;
    tight_sig_limits.max_detached_signatures = 8;
    assert_eq!(
        export_bundle(&ExportRequest {
            bundle_id: "mh2-over-sigs".to_owned(),
            artifact_class: ArtifactClass::TrustUpdate,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: vec![r1.clone(), r2.clone(), r3.clone()],
            timestamp_version: 1,
            timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
            snapshot_version: 1,
            snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
            targets_version: 1,
            targets_expires_at_epoch_secs: EXPIRES_EPOCH,
            objects: Vec::new(),
            manifest_extra_fields: BTreeMap::new(),
            limits: tight_sig_limits,
            role_signers: &signers,
            signer: &crypto,
            verifier: &crypto,
        }),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        })
    );

    let exported = export_bundle(&ExportRequest {
        bundle_id: "mh2-threshold-1-2-3".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![r1.clone(), r2.clone(), r3.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: Vec::new(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    // Verify importing the exact same multi-hop archive when pinned at v1, v2, OR v3!
    let make_pin_policy =
        |root: &TufRootMetadata| -> Result<ImportPolicy<'_>, Box<dyn std::error::Error>> {
            let root_sha512 = try_sha512(&root.to_mcj1_bytes()?)?;
            let mut pinned_roots = BTreeMap::new();
            pinned_roots.insert(
                ArtifactClass::TrustUpdate,
                PinnedTrustRoot {
                    root: root.clone(),
                    root_sha512,
                    local_floor_checkpoint: Some(FloorCheckpoint {
                        tenant_id: t_alpha.clone(),
                        epoch: root.trust_floor_epoch,
                        state_digest: root_sha512,
                    }),
                    anchor_floor_checkpoint: None,
                    last_timestamp_version: 0,
                    last_timestamp_sha512: None,
                    last_snapshot_version: 0,
                    last_snapshot_sha512: None,
                    last_targets_version: 0,
                    last_targets_sha512: None,
                    last_crypto_profile_epoch: 0,
                },
            );
            Ok(ImportPolicy {
                destination_tenant_id: t_alpha.clone(),
                pinned_roots,
                limits: BundleLimits::DEFAULT,
                now_epoch_secs: NOW_EPOCH,
                max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
                adoption: None,
                adoption_authority_keys: BTreeMap::new(),
                verifier: &crypto,
                evidence_verifier: None,
                expected_governance_trust_root: None,
                verified_profile_selection: None,
                verified_profile_exceptions: &[],
                expected_crypto_profile: None,
                min_crypto_profile_epoch: 0,
            })
        };

    for (pin_root, expected_verified, expected_unverified) in [
        (&r1, vec![1u64, 2, 3], vec![]),
        (&r2, vec![2u64, 3], vec![1u64]),
        (&r3, vec![3u64], vec![1u64, 2]),
    ] {
        let pol = make_pin_policy(pin_root)?;
        let mut sink = RecordingSink::default();
        let res = verify_and_import_bundle(&exported.archive_bytes, &pol, &mut sink)?;
        assert_eq!(res.active_root().version, 3);
        assert_eq!(sink.commit_calls, 1);
        let committed = &sink
            .committed
            .as_ref()
            .ok_or("missing committed record")?
            .record;
        let actual_verified: Vec<u64> = committed.trust_roots.keys().copied().collect();
        let actual_unverified: Vec<u64> =
            committed.unverified_pre_pin_roots.keys().copied().collect();
        assert_eq!(actual_verified, expected_verified);
        assert_eq!(actual_unverified, expected_unverified);
        let reexported = reexport_committed_bundle(committed, BundleLimits::DEFAULT)?;
        assert_eq!(reexported.archive_bytes, exported.archive_bytes);
    }

    // Corrupting a historical v1 signature when client is pinned at v2 fails closed.
    let corrupt_hist_sig = rewrite_archive(&exported.archive_bytes, |map| {
        if let Some(bytes) = map.get_mut("signatures/root/1/rk-1.json")
            && let Ok(mut sig) = DetachedSignatureFile::from_mcj1_bytes(bytes)
        {
            if let Some(first) = sig.components.first_mut()
                && let Some(b) = first.signature.first_mut()
            {
                *b ^= 0xff;
            }
            if let Ok(rewritten) = sig.to_mcj1_bytes() {
                *bytes = rewritten;
            }
        }
    })?;
    let pol_v2 = make_pin_policy(&r2)?;
    let mut bad_sink = RecordingSink::default();
    assert!(verify_and_import_bundle(&corrupt_hist_sig, &pol_v2, &mut bad_sink).is_err());
    assert_eq!(bad_sink.stage_calls, 0);

    // Adding an unauthorized stray historical signature under signatures/root/1/ fails closed.
    let (_, rogue_sk) = make_keypair("rogue-hist", suite, "rogue-hist-seed");
    let r1_bytes = r1.to_mcj1_bytes()?;
    let (rogue_path, rogue_bytes) = sign_detached_file(
        BundleRole::Root,
        "rogue-hist",
        "trust/root/1.json",
        &r1_bytes,
        suite,
        &rogue_sk,
        &crypto,
    )?;
    let with_rogue_hist = rewrite_archive(&exported.archive_bytes, |map| {
        map.insert(rogue_path, rogue_bytes);
    })?;
    assert!(matches!(
        verify_and_import_bundle(&with_rogue_hist, &pol_v2, &mut bad_sink),
        Err(BundleError::UndeclaredEntry { .. })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Non-contiguous archive root chain [1, 3] fails closed even when pinned at v2.
    let gap_archive = rewrite_archive(&exported.archive_bytes, |map| {
        map.remove("trust/root/2.json");
        map.remove("signatures/root/2/rk-1.json");
        map.remove("signatures/root/2/rk-2.json");
        if let Some(mf_bytes) = map.get_mut("manifest.json")
            && let Ok(mut mf) = BundleManifest::from_mcj1_bytes(mf_bytes)
        {
            mf.entries.retain(|e| e.path != "trust/root/2.json");
            if let Ok(rewritten) = mf.to_mcj1_bytes() {
                *mf_bytes = rewritten;
            }
        }
    })?;
    assert!(matches!(
        verify_and_import_bundle(&gap_archive, &pol_v2, &mut bad_sink),
        Err(BundleError::TrustChainInvalid {
            detail: "TUF root rotation skipped intermediate version",
        })
    ));
    assert_eq!(bad_sink.stage_calls, 0);

    // Historical root artifact_class-only and version-only mismatches fail closed independently.
    for tamper_version in [false, true] {
        let mut bad_r1 = r1.clone();
        if tamper_version {
            bad_r1.version = 99;
        } else {
            bad_r1.artifact_class = ArtifactClass::PolicyBundle;
        }
        let bad_r1_bytes = bad_r1.to_mcj1_bytes()?;
        let bad_r1_archive = rewrite_archive(&exported.archive_bytes, |map| {
            map.insert("trust/root/1.json".to_owned(), bad_r1_bytes.clone());
            if let Some(mf_bytes) = map.get_mut("manifest.json")
                && let Ok(mut mf) = BundleManifest::from_mcj1_bytes(mf_bytes)
                && let Ok(bad_r1_h256) = try_sha256(&bad_r1_bytes)
                && let Ok(bad_r1_h512) = try_sha512(&bad_r1_bytes)
            {
                if let Some(entry) = mf
                    .entries
                    .iter_mut()
                    .find(|e| e.path == "trust/root/1.json")
                {
                    entry.size = bad_r1_bytes.len() as u64;
                    entry.sha256 = bad_r1_h256;
                    entry.sha512 = bad_r1_h512;
                }
                if let Ok(rewritten) = mf.to_mcj1_bytes() {
                    *mf_bytes = rewritten;
                }
            }
        })?;
        assert_eq!(
            verify_and_import_bundle(&bad_r1_archive, &pol_v2, &mut bad_sink),
            Err(BundleError::TrustChainInvalid {
                detail: "historical TUF root version or artifact_class mismatch",
            })
        );
        assert_eq!(bad_sink.stage_calls, 0);
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Exercises the full multi-hop trust-floor and anchor checkpoint verification matrix in one fixture"
)]
fn multi_hop_trust_floor_and_anchor_checkpoints_enforce_chain_continuity()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000041")?;
    let t_other = tenant("01941000-0000-7000-8000-000000000042")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let (rk1_pub, rk1_sk) = make_keypair("fm-rk-1", suite, "fm-rk-1-seed");
    let (rk2_pub, rk2_sk) = make_keypair("fm-rk-2", suite, "fm-rk-2-seed");
    let (rk3_pub, rk3_sk) = make_keypair("fm-rk-3", suite, "fm-rk-3-seed");
    let (ts_pub, ts_sk) = make_keypair("fm-ts-1", suite, "fm-ts-1-seed");
    let (sn_pub, sn_sk) = make_keypair("fm-sn-1", suite, "fm-sn-1-seed");
    let (tg_pub, tg_sk) = make_keypair("fm-tg-1", suite, "fm-tg-1-seed");
    let (mf_pub, mf_sk) = make_keypair("fm-mf-1", suite, "fm-mf-1-seed");

    let build_root =
        |version: u64, floor_epoch: u64, rk_id: &str, rk_spec: TufKeySpec| -> TufRootMetadata {
            let mut keys = BTreeMap::new();
            keys.insert(rk_id.to_owned(), rk_spec);
            keys.insert("fm-ts-1".to_owned(), ts_pub.clone());
            keys.insert("fm-sn-1".to_owned(), sn_pub.clone());
            keys.insert("fm-tg-1".to_owned(), tg_pub.clone());
            keys.insert("fm-mf-1".to_owned(), mf_pub.clone());
            let mut roles = BTreeMap::new();
            roles.insert(
                BundleRole::Root,
                TufRoleSpec {
                    key_ids: vec![rk_id.to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Timestamp,
                TufRoleSpec {
                    key_ids: vec!["fm-ts-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Snapshot,
                TufRoleSpec {
                    key_ids: vec!["fm-sn-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Targets,
                TufRoleSpec {
                    key_ids: vec!["fm-tg-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Manifest,
                TufRoleSpec {
                    key_ids: vec!["fm-mf-1".to_owned()],
                    threshold: 1,
                },
            );
            TufRootMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                artifact_class: ArtifactClass::TrustUpdate,
                version,
                expires_at_epoch_secs: EXPIRES_EPOCH,
                trust_floor_epoch: floor_epoch,
                revocation_epoch: 0,
                keys,
                roles,
                critical_extensions: Vec::new(),
            }
        };

    let r1 = build_root(1, 1, "fm-rk-1", rk1_pub.clone());
    let r2 = build_root(2, 2, "fm-rk-2", rk2_pub.clone());
    let r3 = build_root(3, 3, "fm-rk-3", rk3_pub);
    let d1 = try_sha512(&r1.to_mcj1_bytes()?)?;
    let d2 = try_sha512(&r2.to_mcj1_bytes()?)?;
    let d3 = try_sha512(&r3.to_mcj1_bytes()?)?;
    let wrong_digest = try_sha512(b"divergent-root-digest")?;

    let mk_signer = |role: BundleRole, key_id: &str, sk: &[SigningComponentKey]| RoleSigningKey {
        role,
        key_id: key_id.to_owned(),
        suite,
        signing_keys: sk
            .iter()
            .map(|c| SigningComponentKey {
                algorithm: c.algorithm.clone(),
                key_id: c.key_id.clone(),
                secret_key: SecretVec::new(c.secret_key.as_slice().to_vec()),
            })
            .collect(),
        exception_ref: None,
        assurance_label: None,
    };

    let signers_3 = vec![
        mk_signer(BundleRole::Root, "fm-rk-1", &rk1_sk),
        mk_signer(BundleRole::Root, "fm-rk-2", &rk2_sk),
        mk_signer(BundleRole::Root, "fm-rk-3", &rk3_sk),
        mk_signer(BundleRole::Timestamp, "fm-ts-1", &ts_sk),
        mk_signer(BundleRole::Snapshot, "fm-sn-1", &sn_sk),
        mk_signer(BundleRole::Targets, "fm-tg-1", &tg_sk),
        mk_signer(BundleRole::Manifest, "fm-mf-1", &mf_sk),
    ];
    let signers_2 = vec![
        mk_signer(BundleRole::Root, "fm-rk-1", &rk1_sk),
        mk_signer(BundleRole::Root, "fm-rk-2", &rk2_sk),
        mk_signer(BundleRole::Timestamp, "fm-ts-1", &ts_sk),
        mk_signer(BundleRole::Snapshot, "fm-sn-1", &sn_sk),
        mk_signer(BundleRole::Targets, "fm-tg-1", &tg_sk),
        mk_signer(BundleRole::Manifest, "fm-mf-1", &mf_sk),
    ];
    let signers_r2_only = vec![
        mk_signer(BundleRole::Root, "fm-rk-2", &rk2_sk),
        mk_signer(BundleRole::Timestamp, "fm-ts-1", &ts_sk),
        mk_signer(BundleRole::Snapshot, "fm-sn-1", &sn_sk),
        mk_signer(BundleRole::Targets, "fm-tg-1", &tg_sk),
        mk_signer(BundleRole::Manifest, "fm-mf-1", &mf_sk),
    ];

    let export_chain = |id: &str,
                        chain: Vec<TufRootMetadata>,
                        signers: &[RoleSigningKey]|
     -> Result<munio_bundle::roundtrip::ExportedBundle, BundleError> {
        export_bundle(&ExportRequest {
            bundle_id: id.to_owned(),
            artifact_class: ArtifactClass::TrustUpdate,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: chain,
            timestamp_version: 1,
            timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
            snapshot_version: 1,
            snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
            targets_version: 1,
            targets_expires_at_epoch_secs: EXPIRES_EPOCH,
            objects: Vec::new(),
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::DEFAULT,
            role_signers: signers,
            signer: &crypto,
            verifier: &crypto,
        })
    };

    let b3 = export_chain(
        "fm-chain-3",
        vec![r1.clone(), r2.clone(), r3.clone()],
        &signers_3,
    )?;
    let b2 = export_chain("fm-chain-2", vec![r1.clone(), r2.clone()], &signers_2)?;
    let b_r2_only = export_chain("fm-chain-r2", vec![r2.clone()], &signers_r2_only)?;

    let make_policy = |pinned: &TufRootMetadata,
                       pinned_digest: Sha512Digest,
                       local: Option<FloorCheckpoint>,
                       anchor: Option<FloorCheckpoint>|
     -> ImportPolicy<'_> {
        let mut pinned_roots = BTreeMap::new();
        pinned_roots.insert(
            ArtifactClass::TrustUpdate,
            PinnedTrustRoot {
                root: pinned.clone(),
                root_sha512: pinned_digest,
                local_floor_checkpoint: local,
                anchor_floor_checkpoint: anchor,
                last_timestamp_version: 0,
                last_timestamp_sha512: None,
                last_snapshot_version: 0,
                last_snapshot_sha512: None,
                last_targets_version: 0,
                last_targets_sha512: None,
                last_crypto_profile_epoch: 0,
            },
        );
        ImportPolicy {
            destination_tenant_id: t_alpha.clone(),
            pinned_roots,
            limits: BundleLimits::DEFAULT,
            now_epoch_secs: NOW_EPOCH,
            max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            adoption: None,
            adoption_authority_keys: BTreeMap::new(),
            verifier: &crypto,
            evidence_verifier: None,
            expected_governance_trust_root: None,
            verified_profile_selection: None,
            verified_profile_exceptions: &[],
            expected_crypto_profile: None,
            min_crypto_profile_epoch: 0,
        }
    };

    let cp = |epoch: u64, digest: Sha512Digest| FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch,
        state_digest: digest,
    };

    // 1. Multi-hop [r1, r2, r3] with local=(1, d1) and anchor=(3, d3) -> ADMITTED.
    let mut s_ok = RecordingSink::default();
    let res = verify_and_import_bundle(
        &b3.archive_bytes,
        &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(3, d3))),
        &mut s_ok,
    )?;
    assert_eq!(res.active_root().version, 3);
    assert_eq!(*res.active_root_sha512(), d3);
    assert_eq!(*res.final_floor_checkpoint(), cp(3, d3));
    assert_eq!(s_ok.commit_calls, 1);

    // 2. Truncated [r1, r2] with anchor=(3, d3) -> AnchorEpochAhead.
    let mut s_fail = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(
            &b2.archive_bytes,
            &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(3, d3))),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::AnchorEpochAhead {
            anchor: 3,
            candidate: 2,
        }))
    );

    // 3. Divergent final anchor=(3, wrong) on [r1, r2, r3] -> AnchorDigestMismatch.
    assert_eq!(
        verify_and_import_bundle(
            &b3.archive_bytes,
            &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(3, wrong_digest))),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch))
    );

    // 4. Intermediate anchor=(2, d2) on [r1, r2, r3] -> ADMITTED.
    let mut s_mid = RecordingSink::default();
    let res_mid = verify_and_import_bundle(
        &b3.archive_bytes,
        &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(2, d2))),
        &mut s_mid,
    )?;
    assert_eq!(*res_mid.final_floor_checkpoint(), cp(3, d3));

    // 5. Forked intermediate anchor=(2, wrong) on [r1, r2, r3] -> AnchorDigestMismatch.
    assert_eq!(
        verify_and_import_bundle(
            &b3.archive_bytes,
            &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(2, wrong_digest))),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch))
    );

    // 6. Pinned-epoch anchor=(1, d1) on [r1, r2] -> ADMITTED; anchor=(1, wrong) -> AnchorDigestMismatch.
    let mut s_pin = RecordingSink::default();
    let res_pin = verify_and_import_bundle(
        &b2.archive_bytes,
        &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(1, d1))),
        &mut s_pin,
    )?;
    assert_eq!(*res_pin.final_floor_checkpoint(), cp(2, d2));
    assert_eq!(
        verify_and_import_bundle(
            &b2.archive_bytes,
            &make_policy(&r1, d1, Some(cp(1, d1)), Some(cp(1, wrong_digest))),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch))
    );

    // 7. Older anchor behind pinned root (pinned=r2 ep=2, anchor=ep=1) -> ADMITTED.
    let mut s_old_anchor = RecordingSink::default();
    let res_old = verify_and_import_bundle(
        &b_r2_only.archive_bytes,
        &make_policy(&r2, d2, Some(cp(2, d2)), Some(cp(1, wrong_digest))),
        &mut s_old_anchor,
    )?;
    assert_eq!(*res_old.final_floor_checkpoint(), cp(2, d2));

    // 8. local=None still enforces contiguous epoch advancement from pinned root (1 -> 3 fails).
    let r2_jump = build_root(2, 3, "fm-rk-2", rk2_pub);
    let b_jump = export_chain("fm-chain-jump", vec![r1.clone(), r2_jump], &signers_2)?;
    assert_eq!(
        verify_and_import_bundle(
            &b_jump.archive_bytes,
            &make_policy(&r1, d1, None, None),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(
            KernelError::EpochJumpNotPermitted {
                expected: 2,
                candidate: 3,
            }
        ))
    );

    // 9. Upfront tenant mismatch checks on local and anchor floor checkpoints.
    assert_eq!(
        verify_and_import_bundle(
            &b2.archive_bytes,
            &make_policy(
                &r1,
                d1,
                Some(FloorCheckpoint {
                    tenant_id: t_other.clone(),
                    epoch: 1,
                    state_digest: d1,
                }),
                None,
            ),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::TenantMismatch))
    );
    assert_eq!(
        verify_and_import_bundle(
            &b2.archive_bytes,
            &make_policy(
                &r1,
                d1,
                Some(cp(1, d1)),
                Some(FloorCheckpoint {
                    tenant_id: t_other,
                    epoch: 2,
                    state_digest: d2,
                }),
            ),
            &mut s_fail,
        ),
        Err(BundleError::TrustFloor(KernelError::TenantMismatch))
    );
    assert_eq!(s_fail.stage_calls, 0);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Tests key-free committed re-export and every defensive validation branch in one place"
)]
fn committed_bundle_record_reexports_losslessly_without_keys_and_enforces_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000043")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let (rk1_pub, rk1_sk) = make_keypair("re-rk-1", suite, "re-rk-1-seed");
    let (rk2_pub, rk2_sk) = make_keypair("re-rk-2", suite, "re-rk-2-seed");
    let (rk3_pub, rk3_sk) = make_keypair("re-rk-3", suite, "re-rk-3-seed");
    let (ts_pub, ts_sk) = make_keypair("re-ts-1", suite, "re-ts-1-seed");
    let (sn_pub, sn_sk) = make_keypair("re-sn-1", suite, "re-sn-1-seed");
    let (tg_pub, tg_sk) = make_keypair("re-tg-1", suite, "re-tg-1-seed");
    let (mf_pub, mf_sk) = make_keypair("re-mf-1", suite, "re-mf-1-seed");

    let build_root =
        |version: u64, floor_epoch: u64, rk_id: &str, rk_spec: TufKeySpec| -> TufRootMetadata {
            let mut keys = BTreeMap::new();
            keys.insert(rk_id.to_owned(), rk_spec);
            keys.insert("re-ts-1".to_owned(), ts_pub.clone());
            keys.insert("re-sn-1".to_owned(), sn_pub.clone());
            keys.insert("re-tg-1".to_owned(), tg_pub.clone());
            keys.insert("re-mf-1".to_owned(), mf_pub.clone());
            let mut roles = BTreeMap::new();
            roles.insert(
                BundleRole::Root,
                TufRoleSpec {
                    key_ids: vec![rk_id.to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Timestamp,
                TufRoleSpec {
                    key_ids: vec!["re-ts-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Snapshot,
                TufRoleSpec {
                    key_ids: vec!["re-sn-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Targets,
                TufRoleSpec {
                    key_ids: vec!["re-tg-1".to_owned()],
                    threshold: 1,
                },
            );
            roles.insert(
                BundleRole::Manifest,
                TufRoleSpec {
                    key_ids: vec!["re-mf-1".to_owned()],
                    threshold: 1,
                },
            );
            TufRootMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                artifact_class: ArtifactClass::PolicyBundle,
                version,
                expires_at_epoch_secs: EXPIRES_EPOCH,
                trust_floor_epoch: floor_epoch,
                revocation_epoch: 0,
                keys,
                roles,
                critical_extensions: Vec::new(),
            }
        };

    let r1 = build_root(1, 1, "re-rk-1", rk1_pub);
    let r2 = build_root(2, 2, "re-rk-2", rk2_pub);
    let r3 = build_root(3, 3, "re-rk-3", rk3_pub);
    let d1 = try_sha512(&r1.to_mcj1_bytes()?)?;

    let mk_signer = |role: BundleRole, key_id: &str, sk: Vec<SigningComponentKey>| RoleSigningKey {
        role,
        key_id: key_id.to_owned(),
        suite,
        signing_keys: sk,
        exception_ref: None,
        assurance_label: None,
    };
    let signers = vec![
        mk_signer(BundleRole::Root, "re-rk-1", rk1_sk),
        mk_signer(BundleRole::Root, "re-rk-2", rk2_sk),
        mk_signer(BundleRole::Root, "re-rk-3", rk3_sk),
        mk_signer(BundleRole::Timestamp, "re-ts-1", ts_sk),
        mk_signer(BundleRole::Snapshot, "re-sn-1", sn_sk),
        mk_signer(BundleRole::Targets, "re-tg-1", tg_sk),
        mk_signer(BundleRole::Manifest, "re-mf-1", mf_sk),
    ];

    let mut extra_manifest = BTreeMap::new();
    extra_manifest.insert(
        "x_custom_annotation".to_owned(),
        JsonValue::String("preserved-losslessly".to_owned()),
    );
    let mut extra_obj = BTreeMap::new();
    extra_obj.insert("x_priority".to_owned(), JsonValue::Int(7));

    let original = export_bundle(&ExportRequest {
        bundle_id: "reexport-lossless-3root".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![r1.clone(), r2, r3],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"committed-payload-bytes".to_vec(),
            extra_fields: extra_obj,
        }],
        manifest_extra_fields: extra_manifest,
        limits: BundleLimits::DEFAULT,
        role_signers: &signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let mut pinned_roots = BTreeMap::new();
    pinned_roots.insert(
        ArtifactClass::PolicyBundle,
        PinnedTrustRoot {
            root: r1,
            root_sha512: d1,
            local_floor_checkpoint: Some(FloorCheckpoint {
                tenant_id: t_alpha.clone(),
                epoch: 1,
                state_digest: d1,
            }),
            anchor_floor_checkpoint: None,
            last_timestamp_version: 0,
            last_timestamp_sha512: None,
            last_snapshot_version: 0,
            last_snapshot_sha512: None,
            last_targets_version: 0,
            last_targets_sha512: None,
            last_crypto_profile_epoch: 0,
        },
    );
    let policy = ImportPolicy {
        destination_tenant_id: t_alpha,
        pinned_roots,
        limits: BundleLimits::DEFAULT,
        now_epoch_secs: NOW_EPOCH,
        max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        adoption: None,
        adoption_authority_keys: BTreeMap::new(),
        verifier: &crypto,
        evidence_verifier: None,
        expected_governance_trust_root: None,
        verified_profile_selection: None,
        verified_profile_exceptions: &[],
        expected_crypto_profile: None,
        min_crypto_profile_epoch: 0,
    };

    let mut sink = RecordingSink::default();
    let imported = verify_and_import_bundle(&original.archive_bytes, &policy, &mut sink)?;
    assert_eq!(imported.active_root().version, 3);
    let committed = sink
        .committed
        .as_ref()
        .ok_or("missing committed payload")?
        .record
        .clone();
    assert_eq!(committed.trust_roots.len(), 3);
    assert_eq!(committed.objects.len(), 1);
    assert!(!committed.signatures.is_empty());

    // Key-free deterministic re-export from CommittedBundleRecord alone — also verify exact-fit
    // boundary limits succeed (len == limit is permitted; only len > limit fails).
    let parsed_manifest = BundleManifest::from_mcj1_bytes(&committed.manifest_bytes)?;
    let max_single_len = committed
        .trust_roots
        .values()
        .map(Vec::len)
        .chain(committed.objects.values().map(Vec::len))
        .chain([
            committed.timestamp_bytes.len(),
            committed.snapshot_bytes.len(),
            committed.targets_bytes.len(),
        ])
        .max()
        .unwrap_or(1) as u64;
    let max_sig_len = committed
        .signatures
        .values()
        .map(Vec::len)
        .max()
        .unwrap_or(1) as u64;
    let exact_fit_limits = BundleLimits {
        max_manifest_bytes: committed.manifest_bytes.len() as u64,
        max_manifest_objects: parsed_manifest.entries.len(),
        max_detached_signatures: committed.signatures.len(),
        max_single_object_bytes: max_single_len,
        max_signature_file_bytes: max_sig_len,
        ..BundleLimits::DEFAULT
    };
    let reexported = reexport_committed_bundle(&committed, exact_fit_limits)?;
    assert_eq!(reexported.archive_bytes, original.archive_bytes);
    assert_eq!(reexported.archive_sha512, original.archive_sha512);
    assert_eq!(reexported.manifest_sha512, original.manifest_sha512);
    let report = compare_round_trip(
        &original.archive_bytes,
        &reexported.archive_bytes,
        &BundleLimits::DEFAULT,
    )?;
    assert!(report.archive_bytes_identical);
    assert_eq!(report.object_count, 1);

    // Re-importing the key-free re-exported archive succeeds cleanly.
    let mut sink2 = RecordingSink::default();
    let reimported = verify_and_import_bundle(&reexported.archive_bytes, &policy, &mut sink2)?;
    assert_eq!(
        reimported.active_root_sha512(),
        imported.active_root_sha512()
    );

    // Negative validation branches on reexport_committed_bundle.
    let bad_limits = BundleLimits {
        max_total_expanded_bytes: 0,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&committed, bad_limits),
        Err(BundleError::SizeLimit {
            dimension: "zero_limit",
        })
    );

    let tiny_manifest_limits = BundleLimits {
        max_manifest_bytes: 16,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&committed, tiny_manifest_limits),
        Err(BundleError::SizeLimit {
            dimension: "manifest_bytes",
        })
    );

    let tiny_manifest_objs = BundleLimits {
        max_manifest_objects: 1,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&committed, tiny_manifest_objs),
        Err(BundleError::SizeLimit {
            dimension: "manifest_objects",
        })
    );

    let mut bad_sha = committed.clone();
    bad_sha.manifest_sha512 = try_sha512(b"wrong-manifest-sha")?;
    assert_eq!(
        reexport_committed_bundle(&bad_sha, BundleLimits::DEFAULT),
        Err(BundleError::DigestMismatch {
            path: "manifest.json".to_owned(),
        })
    );

    let mut no_roots = committed.clone();
    no_roots.trust_roots.clear();
    assert_eq!(
        reexport_committed_bundle(&no_roots, BundleLimits::DEFAULT),
        Err(BundleError::MissingEntry {
            path: "trust/root/1.json".to_owned(),
        })
    );

    let tiny_sigs = BundleLimits {
        max_detached_signatures: 1,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&committed, tiny_sigs),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        })
    );

    let mut bad_root_ver = committed.clone();
    let r1_bytes = bad_root_ver
        .trust_roots
        .get(&1)
        .ok_or("missing r1")?
        .clone();
    bad_root_ver.trust_roots.insert(99, r1_bytes);
    assert_eq!(
        reexport_committed_bundle(&bad_root_ver, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed TUF root version disagrees with map key",
        })
    );

    // Per-component single_object_bytes size checks (root, timestamp, snapshot, targets, object).
    let root_max = committed
        .trust_roots
        .values()
        .map(Vec::len)
        .max()
        .unwrap_or(0) as u64;
    let ts_len = committed.timestamp_bytes.len() as u64;
    let snap_len = committed.snapshot_bytes.len() as u64;
    let targets_len = committed.targets_bytes.len() as u64;
    let obj_path = committed
        .objects
        .keys()
        .next()
        .ok_or("missing object")?
        .clone();

    let mut huge_root = committed.clone();
    huge_root.trust_roots.insert(1, vec![b' '; 4096]);
    let lim_below_4096 = BundleLimits {
        max_single_object_bytes: root_max.max(ts_len).max(snap_len).max(targets_len) + 64,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&huge_root, lim_below_4096),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    let mut huge_ts = committed.clone();
    huge_ts.timestamp_bytes = vec![b' '; 4096];
    assert_eq!(
        reexport_committed_bundle(&huge_ts, lim_below_4096),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    let mut huge_snap = committed.clone();
    huge_snap.snapshot_bytes = vec![b' '; 4096];
    assert_eq!(
        reexport_committed_bundle(&huge_snap, lim_below_4096),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    let mut huge_targets = committed.clone();
    huge_targets.targets_bytes = vec![b' '; 4096];
    assert_eq!(
        reexport_committed_bundle(&huge_targets, lim_below_4096),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    let mut huge_obj = committed.clone();
    huge_obj.objects.insert(obj_path.clone(), vec![0u8; 4096]);
    assert_eq!(
        reexport_committed_bundle(&huge_obj, lim_below_4096),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    // Invalid object path class.
    let mut bad_obj_path = committed.clone();
    bad_obj_path
        .objects
        .insert("trust/timestamp.json".to_owned(), b"x".to_vec());
    assert!(matches!(
        reexport_committed_bundle(&bad_obj_path, BundleLimits::DEFAULT),
        Err(BundleError::InvalidEntryPath { .. })
    ));

    // Missing manifest entry.
    let mut missing_obj = committed.clone();
    missing_obj.objects.remove(&obj_path);
    assert!(matches!(
        reexport_committed_bundle(&missing_obj, BundleLimits::DEFAULT),
        Err(BundleError::MissingEntry { path }) if path.starts_with("objects/sha256/")
    ));

    // Undeclared object entry.
    let mut extra_undeclared = committed.clone();
    let stray_data = b"stray-object-data";
    let stray_path = format!("objects/sha256/{}", try_sha256(stray_data)?.to_hex());
    extra_undeclared
        .objects
        .insert(stray_path, stray_data.to_vec());
    assert!(matches!(
        reexport_committed_bundle(&extra_undeclared, BundleLimits::DEFAULT),
        Err(BundleError::UndeclaredEntry { path }) if path.starts_with("objects/sha256/")
    ));

    // Independent size-only, sha256-only, and sha512-only manifest entry digest mismatches.
    for mode in 0u8..3 {
        let mut tampered = committed.clone();
        let mut mf = BundleManifest::from_mcj1_bytes(&tampered.manifest_bytes)?;
        let entry = mf
            .entries
            .iter_mut()
            .find(|e| e.path == obj_path)
            .ok_or("missing object manifest entry")?;
        match mode {
            0 => entry.size += 1,
            1 => entry.sha256 = try_sha256(b"wrong-sha256")?,
            _ => entry.sha512 = try_sha512(b"wrong-sha512")?,
        }
        tampered.manifest_bytes = mf.to_mcj1_bytes()?;
        tampered.manifest_sha512 = try_sha512(&tampered.manifest_bytes)?;
        assert!(matches!(
            reexport_committed_bundle(&tampered, BundleLimits::DEFAULT),
            Err(BundleError::DigestMismatch { path }) if path.starts_with("objects/sha256/")
        ));
    }

    // Invalid signature path class and signature_file_bytes limit.
    let mut bad_sig_path = committed.clone();
    bad_sig_path
        .signatures
        .insert("trust/timestamp.json".to_owned(), b"{}".to_vec());
    assert!(matches!(
        reexport_committed_bundle(&bad_sig_path, BundleLimits::DEFAULT),
        Err(BundleError::InvalidEntryPath { .. })
    ));

    let tiny_sig_file = BundleLimits {
        max_signature_file_bytes: 16,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        reexport_committed_bundle(&committed, tiny_sig_file),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes",
        })
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Verifies canonical MCJ-1 rejection across every metadata path class and empty critical_extensions"
)]
fn compare_round_trip_and_parsers_reject_noncanonical_mcj1_and_empty_critical_extensions()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000044")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "canon-rt")?;
    let exported = export_bundle(&ExportRequest {
        bundle_id: "canon-rt-bundle".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha,
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"canon-check-payload".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let entries = read_mnb1_archive(&exported.archive_bytes, BundleLimits::DEFAULT)?;
    let sig_path = entries
        .iter()
        .find(|e| e.path.starts_with("signatures/timestamp/"))
        .ok_or("missing timestamp signature")?
        .path
        .clone();

    // Noncanonical JSON (leading space before closing brace -> valid JSON, noncanonical MCJ-1)
    // must be rejected by compare_round_trip in BOTH original_archive and reexported_archive
    // across manifest, all 4 TUF metadata types, and detached signatures.
    let noncanonicalize = |bytes: &[u8]| -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(last) = out.pop() {
            out.push(b' ');
            out.push(last);
        }
        out
    };

    for target_path in [
        "manifest.json",
        "trust/root/1.json",
        "trust/timestamp.json",
        "trust/snapshot.json",
        "trust/targets.json",
        sig_path.as_str(),
    ] {
        let noncanon_archive = rewrite_archive(&exported.archive_bytes, |map| {
            if let Some(bytes) = map.get_mut(target_path) {
                *bytes = noncanonicalize(bytes);
            }
        })?;
        assert_eq!(
            compare_round_trip(
                &noncanon_archive,
                &exported.archive_bytes,
                &BundleLimits::DEFAULT
            ),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            }),
            "expected noncanonical original rejection for {target_path}"
        );
        assert_eq!(
            compare_round_trip(
                &exported.archive_bytes,
                &noncanon_archive,
                &BundleLimits::DEFAULT
            ),
            Err(BundleError::SchemaViolation {
                detail: "metadata bytes are not canonical MCJ-1",
            }),
            "expected noncanonical reexported rejection for {target_path}"
        );
    }

    // Explicit empty `"critical_extensions": []` in canonical MCJ-1 must be rejected on all 6 types.
    let inject_empty_ce = |bytes: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let JsonValue::Object(mut map) = mcj1::parse(std::str::from_utf8(bytes)?)? else {
            return Err("expected JSON object".into());
        };
        map.insert(
            "critical_extensions".to_owned(),
            JsonValue::Array(Vec::new()),
        );
        Ok(JsonValue::Object(map).to_canonical_string()?.into_bytes())
    };
    let entry_map: BTreeMap<String, Vec<u8>> =
        entries.into_iter().map(|e| (e.path, e.content)).collect();
    let expected_noncanon = BundleError::SchemaViolation {
        detail: "metadata bytes are not canonical MCJ-1",
    };
    assert_eq!(
        BundleManifest::from_mcj1_bytes(&inject_empty_ce(
            entry_map.get("manifest.json").ok_or("missing manifest")?
        )?),
        Err(expected_noncanon.clone())
    );
    assert_eq!(
        TufRootMetadata::from_mcj1_bytes(&inject_empty_ce(
            entry_map.get("trust/root/1.json").ok_or("missing root")?
        )?),
        Err(expected_noncanon.clone())
    );
    assert_eq!(
        TufTimestampMetadata::from_mcj1_bytes(&inject_empty_ce(
            entry_map
                .get("trust/timestamp.json")
                .ok_or("missing timestamp")?
        )?),
        Err(expected_noncanon.clone())
    );
    assert_eq!(
        TufSnapshotMetadata::from_mcj1_bytes(&inject_empty_ce(
            entry_map
                .get("trust/snapshot.json")
                .ok_or("missing snapshot")?
        )?),
        Err(expected_noncanon.clone())
    );
    assert_eq!(
        TufTargetsMetadata::from_mcj1_bytes(&inject_empty_ce(
            entry_map
                .get("trust/targets.json")
                .ok_or("missing targets")?
        )?),
        Err(expected_noncanon.clone())
    );
    assert_eq!(
        DetachedSignatureFile::from_mcj1_bytes(&inject_empty_ce(
            entry_map.get(&sig_path).ok_or("missing sig")?
        )?),
        Err(expected_noncanon)
    );

    // compare_round_trip enforces signature_file_bytes and detached_signatures bounds.
    let tiny_sig_bytes = BundleLimits {
        max_signature_file_bytes: 16,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        compare_round_trip(
            &exported.archive_bytes,
            &exported.archive_bytes,
            &tiny_sig_bytes
        ),
        Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes",
        })
    );
    let tiny_sig_count = BundleLimits {
        max_detached_signatures: 1,
        ..BundleLimits::DEFAULT
    };
    assert_eq!(
        compare_round_trip(
            &exported.archive_bytes,
            &exported.archive_bytes,
            &tiny_sig_count
        ),
        Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        })
    );
    Ok(())
}

fn clone_role_signer(src: &RoleSigningKey) -> RoleSigningKey {
    RoleSigningKey {
        role: src.role,
        key_id: src.key_id.clone(),
        suite: src.suite,
        signing_keys: src
            .signing_keys
            .iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect(),
        exception_ref: src.exception_ref,
        assurance_label: src.assurance_label,
    }
}

fn build_threshold_fixture(
    artifact_class: ArtifactClass,
    root_version: u64,
    trust_floor_epoch: u64,
    revocation_epoch: u64,
    threshold: usize,
    seed_suffix: &str,
) -> Result<TestBundleFixture, Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let mut keys = BTreeMap::new();
    let mut roles = BTreeMap::new();
    let mut signers = Vec::new();

    for role in BundleRole::ALL {
        let mut role_key_ids = Vec::with_capacity(threshold);
        for idx in 1..=threshold {
            let key_id = format!("{}-k{idx}-{seed_suffix}", role.as_str());
            let (spec, sk) = make_keypair(&key_id, suite, &format!("{key_id}-seed"));
            keys.insert(key_id.clone(), spec);
            role_key_ids.push(key_id.clone());
            signers.push(RoleSigningKey {
                role,
                key_id,
                suite,
                signing_keys: sk,
                exception_ref: None,
                assurance_label: None,
            });
        }
        role_key_ids.sort();
        roles.insert(
            role,
            TufRoleSpec {
                threshold,
                key_ids: role_key_ids,
            },
        );
    }

    let root = TufRootMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: root_version,
        artifact_class,
        expires_at_epoch_secs: EXPIRES_EPOCH,
        trust_floor_epoch,
        revocation_epoch,
        keys,
        roles,
        critical_extensions: Vec::new(),
    };
    let root_bytes = root.to_mcj1_bytes()?;
    let root_sha512 = try_sha512(&root_bytes)?;
    Ok(TestBundleFixture {
        root,
        root_sha512,
        signers,
    })
}

#[test]
fn export_bundle_validates_signer_authorization_suites_and_quorums()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000091")?;
    let fix1 = build_threshold_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, 2, "q1")?;
    let fix2 = build_threshold_fixture(ArtifactClass::PolicyBundle, 2, 2, 2, 2, "q2")?;
    let rogue = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "rogue")?;

    let try_export = |roots: Vec<TufRootMetadata>, signers: &[RoleSigningKey]| {
        export_bundle(&ExportRequest {
            bundle_id: "export-signer-auth-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: t_alpha.clone(),
            created_at_epoch_secs: NOW_EPOCH,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: roots,
            timestamp_version: 1,
            timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
            snapshot_version: 1,
            snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
            targets_version: 1,
            targets_expires_at_epoch_secs: EXPIRES_EPOCH,
            objects: vec![ExportObject {
                algorithm: ObjectDigestAlgorithm::Sha256,
                content_kind: EntryContentKind::Object,
                data: b"quorum-verified-payload".to_vec(),
                extra_fields: BTreeMap::new(),
            }],
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::DEFAULT,
            role_signers: signers,
            signer: &crypto,
            verifier: &crypto,
        })
    };

    // 1. Zero signers rejected.
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &[]),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // 2. Missing any required non-root role rejected.
    for omitted_role in [
        BundleRole::Timestamp,
        BundleRole::Snapshot,
        BundleRole::Targets,
        BundleRole::Manifest,
    ] {
        let partial: Vec<RoleSigningKey> = fix1
            .signers
            .iter()
            .filter(|s| s.role != omitted_role)
            .map(clone_role_signer)
            .collect();
        assert!(matches!(
            try_export(vec![fix1.root.clone()], &partial),
            Err(BundleError::TrustChainInvalid { .. })
        ));
    }

    // 3. Below-threshold non-root signer set (1 of 2) rejected.
    let mut dropped_one_manifest = false;
    let below_threshold_manifest: Vec<RoleSigningKey> = fix1
        .signers
        .iter()
        .filter(|s| {
            if s.role == BundleRole::Manifest && !dropped_one_manifest {
                dropped_one_manifest = true;
                false
            } else {
                true
            }
        })
        .map(clone_role_signer)
        .collect();
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &below_threshold_manifest),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // 4. Below-threshold base root signer set (1 of 2) rejected, whereas offline-root export
    // (0 root signers on a single pinned root) succeeds and imports cleanly.
    let mut dropped_one_root = false;
    let below_threshold_base_root: Vec<RoleSigningKey> = fix1
        .signers
        .iter()
        .filter(|s| {
            if s.role == BundleRole::Root && !dropped_one_root {
                dropped_one_root = true;
                false
            } else {
                true
            }
        })
        .map(clone_role_signer)
        .collect();
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &below_threshold_base_root),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    let offline_root_signers: Vec<RoleSigningKey> = fix1
        .signers
        .iter()
        .filter(|s| s.role != BundleRole::Root)
        .map(clone_role_signer)
        .collect();
    let offline_root_exported = try_export(vec![fix1.root.clone()], &offline_root_signers)?;
    let policy1 = sample_policy(t_alpha.clone(), &fix1, &crypto);
    let mut offline_sink = RecordingSink::default();
    verify_and_import_bundle(
        &offline_root_exported.archive_bytes,
        &policy1,
        &mut offline_sink,
    )?;
    assert_eq!(offline_sink.commit_calls, 1);

    // 5. Extra unauthorized non-root signer rejected even when quorum is otherwise met.
    let mut with_extra_non_root: Vec<RoleSigningKey> =
        fix1.signers.iter().map(clone_role_signer).collect();
    let rogue_manifest = rogue
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Manifest)
        .ok_or("missing rogue manifest signer")?;
    with_extra_non_root.push(clone_role_signer(rogue_manifest));
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &with_extra_non_root),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // 6. Extra unauthorized root signer rejected (no forced active-root fallback).
    let mut with_extra_root: Vec<RoleSigningKey> =
        fix1.signers.iter().map(clone_role_signer).collect();
    let rogue_root = rogue
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Root)
        .ok_or("missing rogue root signer")?;
    with_extra_root.push(clone_role_signer(rogue_root));
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &with_extra_root),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // 7. Suite mismatch on authorized non-root or root signer rejected.
    let mut suite_mismatch_signers: Vec<RoleSigningKey> =
        fix1.signers.iter().map(clone_role_signer).collect();
    if let Some(first_manifest) = suite_mismatch_signers
        .iter_mut()
        .find(|s| s.role == BundleRole::Manifest)
    {
        first_manifest.suite = SignatureSuite::Mns2Ed25519MlDsa65;
    }
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &suite_mismatch_signers),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    let mut component_mismatch_signers: Vec<RoleSigningKey> =
        fix1.signers.iter().map(clone_role_signer).collect();
    if let Some(first_root) = component_mismatch_signers
        .iter_mut()
        .find(|s| s.role == BundleRole::Root)
        && let Some(comp) = first_root.signing_keys.first_mut()
    {
        comp.key_id = "wrong-component-id".to_owned();
    }
    assert!(matches!(
        try_export(vec![fix1.root.clone()], &component_mismatch_signers),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // 8. Incomplete rotation cross-signing quorum (missing old or new root threshold) rejected.
    let v1_roots: Vec<RoleSigningKey> = fix1
        .signers
        .iter()
        .filter(|s| s.role == BundleRole::Root)
        .map(clone_role_signer)
        .collect();
    let v2_all: Vec<RoleSigningKey> = fix2.signers.iter().map(clone_role_signer).collect();

    // Missing all prior v1 root signers.
    assert!(matches!(
        try_export(vec![fix1.root.clone(), fix2.root.clone()], &v2_all),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Only 1 of 2 prior v1 root signers.
    let mut partial_old_rot: Vec<RoleSigningKey> = v2_all.iter().map(clone_role_signer).collect();
    partial_old_rot.push(clone_role_signer(&v1_roots[0]));
    assert!(matches!(
        try_export(vec![fix1.root.clone(), fix2.root.clone()], &partial_old_rot),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Full v1 root quorum + only 1 of 2 new v2 root signers.
    let mut dropped_v2_root = false;
    let mut partial_new_rot: Vec<RoleSigningKey> = v2_all
        .iter()
        .filter(|s| {
            if s.role == BundleRole::Root && !dropped_v2_root {
                dropped_v2_root = true;
                false
            } else {
                true
            }
        })
        .map(clone_role_signer)
        .collect();
    for s in &v1_roots {
        partial_new_rot.push(clone_role_signer(s));
    }
    assert!(matches!(
        try_export(vec![fix1.root.clone(), fix2.root.clone()], &partial_new_rot),
        Err(BundleError::TrustChainInvalid { .. })
    ));

    // Complete 2-of-2 rotation quorum exports cleanly and imports against pinned v1.
    let mut full_rot_signers: Vec<RoleSigningKey> = v2_all.iter().map(clone_role_signer).collect();
    for s in &v1_roots {
        full_rot_signers.push(clone_role_signer(s));
    }
    let full_rot_exported = try_export(
        vec![fix1.root.clone(), fix2.root.clone()],
        &full_rot_signers,
    )?;
    let mut rot_sink = RecordingSink::default();
    verify_and_import_bundle(&full_rot_exported.archive_bytes, &policy1, &mut rot_sink)?;
    assert_eq!(rot_sink.commit_calls, 1);
    Ok(())
}

#[test]
fn export_bundle_and_import_enforce_identical_single_object_cap_on_tuf_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000092")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "tufcap")?;

    // Include enough small distinct objects so `trust/targets.json` is strictly larger than
    // `trust/root/1.json`, `trust/snapshot.json`, `trust/timestamp.json`, and every object payload,
    // while `max_manifest_bytes` is deliberately much larger than `max_single_object_bytes`.
    let objects: Vec<ExportObject> = (0u32..32)
        .map(|i| ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: format!("small-target-payload-{i:04}").into_bytes(),
            extra_fields: BTreeMap::new(),
        })
        .collect();

    let baseline = export_bundle(&ExportRequest {
        bundle_id: "tuf-cap-symmetry-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: objects.clone(),
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let entries = read_mnb1_archive(&baseline.archive_bytes, BundleLimits::DEFAULT)?;
    let targets_len = u64::try_from(
        entries
            .iter()
            .find(|e| e.path == "trust/targets.json")
            .ok_or("missing trust/targets.json")?
            .content
            .len(),
    )?;
    let root_len = u64::try_from(
        entries
            .iter()
            .find(|e| e.path == "trust/root/1.json")
            .ok_or("missing trust/root/1.json")?
            .content
            .len(),
    )?;
    assert!(
        targets_len > root_len,
        "test requires trust/targets.json ({targets_len}) to exceed trust/root/1.json ({root_len})"
    );

    // Exact-limit case: `max_single_object_bytes == targets_len` with a larger `max_manifest_bytes`.
    let exact_limits = BundleLimits {
        max_single_object_bytes: targets_len,
        max_manifest_bytes: targets_len.saturating_mul(4),
        max_total_expanded_bytes: targets_len.saturating_mul(32),
        ..BundleLimits::DEFAULT
    };
    let exact_exported = export_bundle(&ExportRequest {
        bundle_id: "tuf-cap-symmetry-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: objects.clone(),
        manifest_extra_fields: BTreeMap::new(),
        limits: exact_limits,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let mut exact_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    exact_policy.limits = exact_limits;
    let mut exact_sink = RecordingSink::default();
    verify_and_import_bundle(
        &exact_exported.archive_bytes,
        &exact_policy,
        &mut exact_sink,
    )?;
    assert_eq!(exact_sink.commit_calls, 1);

    // Limit-plus-one case: `max_single_object_bytes == targets_len - 1` with larger manifest cap.
    // Both export and import must fail with the exact same `single_object_bytes` SizeLimit error.
    let one_under_limits = BundleLimits {
        max_single_object_bytes: targets_len - 1,
        max_manifest_bytes: targets_len.saturating_mul(4),
        max_total_expanded_bytes: targets_len.saturating_mul(32),
        ..BundleLimits::DEFAULT
    };
    let export_over = export_bundle(&ExportRequest {
        bundle_id: "tuf-cap-symmetry-01".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects,
        manifest_extra_fields: BTreeMap::new(),
        limits: one_under_limits,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    });
    assert_eq!(
        export_over,
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );

    let mut under_policy = sample_policy(t_alpha, &fix, &crypto);
    under_policy.limits = one_under_limits;
    let mut under_sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(
            &exact_exported.archive_bytes,
            &under_policy,
            &mut under_sink
        ),
        Err(BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })
    );
    assert_eq!(under_sink.stage_calls, 0);
    Ok(())
}

/// Remove `trust/root/1.json` (and any `signatures/root/1/*`) from a rotated `v1 -> v2` archive
/// while keeping `trust/root/2.json` and its cross-signatures intact, then re-sign `manifest.json`,
/// `trust/targets.json`, `trust/snapshot.json`, and `trust/timestamp.json` with `active_fix`.
fn strip_root_v1_and_resign_metadata(
    archive: &[u8],
    active_fix: &TestBundleFixture,
    crypto: &DeterministicTestCrypto,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let parsed = read_mnb1_archive(archive, BundleLimits::DEFAULT)?;
    let mut map: BTreeMap<String, Vec<u8>> = parsed
        .into_iter()
        .map(|ArchiveEntry { path, content }| (path, content))
        .collect();

    map.remove("trust/root/1.json");
    let v1_sigs: Vec<String> = map
        .keys()
        .filter(|p| p.starts_with("signatures/root/1/"))
        .cloned()
        .collect();
    for p in v1_sigs {
        map.remove(&p);
    }

    let manifest_bytes_old = map.get("manifest.json").cloned().unwrap_or_default();
    let mut manifest = BundleManifest::from_mcj1_bytes(&manifest_bytes_old)?;
    manifest.entries.retain(|e| e.path != "trust/root/1.json");
    let new_manifest_bytes = manifest.to_mcj1_bytes()?;
    let new_manifest_size = u64::try_from(new_manifest_bytes.len())?;
    let new_manifest_sha256 = try_sha256(&new_manifest_bytes)?;
    let new_manifest_sha512 = try_sha512(&new_manifest_bytes)?;
    map.insert("manifest.json".to_owned(), new_manifest_bytes.clone());

    let targets_bytes_old = map.get("trust/targets.json").cloned().unwrap_or_default();
    let mut targets = TufTargetsMetadata::from_mcj1_bytes(&targets_bytes_old)?;
    targets.targets.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: new_manifest_size,
            sha256: new_manifest_sha256,
            sha512: new_manifest_sha512,
        },
    );
    let new_targets_bytes = targets.to_mcj1_bytes()?;
    let new_targets_size = u64::try_from(new_targets_bytes.len())?;
    let new_targets_sha256 = try_sha256(&new_targets_bytes)?;
    let new_targets_sha512 = try_sha512(&new_targets_bytes)?;
    map.insert("trust/targets.json".to_owned(), new_targets_bytes.clone());

    let snapshot_bytes_old = map.get("trust/snapshot.json").cloned().unwrap_or_default();
    let mut snapshot = TufSnapshotMetadata::from_mcj1_bytes(&snapshot_bytes_old)?;
    snapshot.targets_size = new_targets_size;
    snapshot.targets_sha256 = new_targets_sha256;
    snapshot.targets_sha512 = new_targets_sha512;
    snapshot.manifest_size = new_manifest_size;
    snapshot.manifest_sha256 = new_manifest_sha256;
    snapshot.manifest_sha512 = new_manifest_sha512;
    let new_snapshot_bytes = snapshot.to_mcj1_bytes()?;
    let new_snapshot_size = u64::try_from(new_snapshot_bytes.len())?;
    let new_snapshot_sha256 = try_sha256(&new_snapshot_bytes)?;
    let new_snapshot_sha512 = try_sha512(&new_snapshot_bytes)?;
    map.insert("trust/snapshot.json".to_owned(), new_snapshot_bytes.clone());

    let timestamp_bytes_old = map.get("trust/timestamp.json").cloned().unwrap_or_default();
    let mut timestamp = TufTimestampMetadata::from_mcj1_bytes(&timestamp_bytes_old)?;
    timestamp.snapshot_size = new_snapshot_size;
    timestamp.snapshot_sha256 = new_snapshot_sha256;
    timestamp.snapshot_sha512 = new_snapshot_sha512;
    let new_timestamp_bytes = timestamp.to_mcj1_bytes()?;
    map.insert(
        "trust/timestamp.json".to_owned(),
        new_timestamp_bytes.clone(),
    );

    for signer in &active_fix.signers {
        let (target_path, subject_bytes): (&str, &[u8]) = match signer.role {
            BundleRole::Manifest => ("manifest.json", &new_manifest_bytes),
            BundleRole::Targets => ("trust/targets.json", &new_targets_bytes),
            BundleRole::Snapshot => ("trust/snapshot.json", &new_snapshot_bytes),
            BundleRole::Timestamp => ("trust/timestamp.json", &new_timestamp_bytes),
            BundleRole::Root => continue,
        };
        let (sig_path, sig_bytes) = sign_detached_file(
            signer.role,
            &signer.key_id,
            target_path,
            subject_bytes,
            signer.suite,
            &signer.signing_keys,
            crypto,
        )?;
        map.insert(sig_path, sig_bytes);
    }

    Ok(write_mnb1_archive(
        map.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
        BundleLimits::DEFAULT,
    )?)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers present and omitted pinned root entries for both equal-epoch and advancing-epoch rotations plus anchor continuity"
)]
fn initial_local_checkpoint_contradiction_rejected_with_or_without_pinned_root_entry()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let payload = b"checkpoint-continuity-payload".to_vec();

    // Case 1: Equal-epoch rotation (v1 epoch 1 -> v2 epoch 1) with trust/root/1.json omitted.
    let fix_v1_eq = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "cp-eq-v1")?;
    let fix_v2_eq = build_fixture(ArtifactClass::PolicyBundle, 2, 1, 1, "cp-eq-v2")?;
    let mut signers_eq: Vec<RoleSigningKey> = fix_v1_eq
        .signers
        .iter()
        .filter(|s| s.role == BundleRole::Root)
        .map(|s| RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: s
                .signing_keys
                .iter()
                .map(|sk| SigningComponentKey {
                    algorithm: sk.algorithm.clone(),
                    key_id: sk.key_id.clone(),
                    secret_key: SecretVec::new(sk.secret_key.as_slice().to_vec()),
                })
                .collect(),
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        })
        .collect();
    signers_eq.extend(fix_v2_eq.signers.iter().map(|s| {
        RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: s
                .signing_keys
                .iter()
                .map(|sk| SigningComponentKey {
                    algorithm: sk.algorithm.clone(),
                    key_id: sk.key_id.clone(),
                    secret_key: SecretVec::new(sk.secret_key.as_slice().to_vec()),
                })
                .collect(),
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        }
    }));
    let eq_with_v1 = export_bundle(&ExportRequest {
        bundle_id: "cp-eq-rot".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix_v1_eq.root.clone(), fix_v2_eq.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: payload.clone(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &signers_eq,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let eq_omitted_v1 =
        strip_root_v1_and_resign_metadata(&eq_with_v1.archive_bytes, &fix_v2_eq, &crypto)?;

    // Consistent local checkpoint succeeds even when trust/root/1.json is omitted.
    let mut ok_eq_policy = sample_policy(t_alpha.clone(), &fix_v1_eq, &crypto);
    ok_eq_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: fix_v1_eq.root_sha512,
    });
    let mut ok_sink = RecordingSink::default();
    let ok_res = verify_and_import_bundle(&eq_omitted_v1, &ok_eq_policy, &mut ok_sink)?;
    assert_eq!(ok_res.active_root().version, 2);
    assert_eq!(ok_sink.commit_calls, 1);
    let ok_eq_committed = &ok_sink
        .committed
        .as_ref()
        .ok_or("missing committed record for equal-epoch omitted-pin import")?
        .record;
    assert_eq!(ok_eq_committed.pinned_root, fix_v1_eq.root);
    assert_eq!(ok_eq_committed.pinned_root_sha512, fix_v1_eq.root_sha512);
    assert_eq!(
        ok_eq_committed
            .trust_roots
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![2u64]
    );
    assert!(ok_eq_committed.unverified_pre_pin_roots.is_empty());
    let reexported_eq_omitted = reexport_committed_bundle(ok_eq_committed, BundleLimits::DEFAULT)?;
    assert_eq!(reexported_eq_omitted.archive_bytes, eq_omitted_v1);
    // Omitted-pin first rotation MUST enforce BOTH pinned-root and new-root thresholds (and
    // never allow zero signatures as if it were the pinned base root).
    for drop_sig in [
        "signatures/root/2/root-k1-cp-eq-v1.json",
        "signatures/root/2/root-k1-cp-eq-v2.json",
    ] {
        let mut missing_rot_sig = ok_eq_committed.clone();
        missing_rot_sig.signatures.remove(drop_sig);
        assert_eq!(
            reexport_committed_bundle(&missing_rot_sig, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "committed signatures do not satisfy TUF root rotation threshold",
            })
        );
    }
    let mut unsigned_omitted_rot = ok_eq_committed.clone();
    unsigned_omitted_rot
        .signatures
        .retain(|p, _| !p.starts_with("signatures/root/2/"));
    assert_eq!(
        reexport_committed_bundle(&unsigned_omitted_rot, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed signatures do not satisfy TUF root rotation threshold",
        })
    );

    // Divergent local checkpoint at pinned epoch 1 must fail closed on BOTH present and omitted paths.
    let mut bad_eq_policy = ok_eq_policy;
    bad_eq_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: try_sha512(b"divergent-local-checkpoint")?,
    });
    for archive in [&eq_with_v1.archive_bytes, &eq_omitted_v1] {
        let mut fail_sink = RecordingSink::default();
        assert_eq!(
            verify_and_import_bundle(archive, &bad_eq_policy, &mut fail_sink),
            Err(BundleError::TrustChainInvalid {
                detail: "active root digest diverges from local trust-floor checkpoint at same epoch",
            })
        );
        assert_eq!(fail_sink.stage_calls, 0);
    }

    // Case 2: Advancing-epoch rotation (v1 epoch 1 -> v2 epoch 2), both present and omitted.
    let fix_v1_adv = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "cp-adv-v1")?;
    let fix_v2_adv = build_fixture(ArtifactClass::PolicyBundle, 2, 2, 1, "cp-adv-v2")?;
    let mut signers_adv: Vec<RoleSigningKey> = fix_v1_adv
        .signers
        .iter()
        .filter(|s| s.role == BundleRole::Root)
        .map(|s| RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: s
                .signing_keys
                .iter()
                .map(|sk| SigningComponentKey {
                    algorithm: sk.algorithm.clone(),
                    key_id: sk.key_id.clone(),
                    secret_key: SecretVec::new(sk.secret_key.as_slice().to_vec()),
                })
                .collect(),
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        })
        .collect();
    signers_adv.extend(fix_v2_adv.signers.iter().map(|s| {
        RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: s
                .signing_keys
                .iter()
                .map(|sk| SigningComponentKey {
                    algorithm: sk.algorithm.clone(),
                    key_id: sk.key_id.clone(),
                    secret_key: SecretVec::new(sk.secret_key.as_slice().to_vec()),
                })
                .collect(),
            exception_ref: s.exception_ref,
            assurance_label: s.assurance_label,
        }
    }));
    let adv_with_v1 = export_bundle(&ExportRequest {
        bundle_id: "cp-adv-rot".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix_v1_adv.root.clone(), fix_v2_adv.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: payload,
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &signers_adv,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let adv_omitted_v1 =
        strip_root_v1_and_resign_metadata(&adv_with_v1.archive_bytes, &fix_v2_adv, &crypto)?;

    // Divergent local checkpoint at pinned epoch 1 must fail closed before rotation updates floor.
    let mut bad_adv_policy = sample_policy(t_alpha.clone(), &fix_v1_adv, &crypto);
    bad_adv_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .local_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha.clone(),
        epoch: 1,
        state_digest: try_sha512(b"divergent-adv-local")?,
    });
    for archive in [&adv_with_v1.archive_bytes, &adv_omitted_v1] {
        let mut fail_sink = RecordingSink::default();
        assert_eq!(
            verify_and_import_bundle(archive, &bad_adv_policy, &mut fail_sink),
            Err(BundleError::TrustChainInvalid {
                detail: "active root digest diverges from local trust-floor checkpoint at same epoch",
            })
        );
        assert_eq!(fail_sink.stage_calls, 0);
    }

    // Consistent local + anchor checkpoints at pinned epoch 1 must succeed when v1 is omitted.
    let mut ok_anchor_policy = sample_policy(t_alpha.clone(), &fix_v1_adv, &crypto);
    {
        let pinned_mut = ok_anchor_policy
            .pinned_roots
            .get_mut(&ArtifactClass::PolicyBundle)
            .ok_or("missing pinned root")?;
        pinned_mut.local_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: fix_v1_adv.root_sha512,
        });
        pinned_mut.anchor_floor_checkpoint = Some(FloorCheckpoint {
            tenant_id: t_alpha.clone(),
            epoch: 1,
            state_digest: fix_v1_adv.root_sha512,
        });
    }
    let mut adv_ok_sink = RecordingSink::default();
    let adv_ok = verify_and_import_bundle(&adv_omitted_v1, &ok_anchor_policy, &mut adv_ok_sink)?;
    assert_eq!(adv_ok.active_root().version, 2);
    assert_eq!(adv_ok.final_floor_checkpoint().epoch, 2);
    assert_eq!(adv_ok_sink.commit_calls, 1);
    let adv_committed = &adv_ok_sink
        .committed
        .as_ref()
        .ok_or("missing committed record for advancing-epoch omitted-pin import")?
        .record;
    assert_eq!(adv_committed.pinned_root, fix_v1_adv.root);
    assert_eq!(adv_committed.pinned_root_sha512, fix_v1_adv.root_sha512);
    assert_eq!(
        adv_committed
            .trust_roots
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![2u64]
    );
    assert!(adv_committed.unverified_pre_pin_roots.is_empty());
    let reexported_adv_omitted = reexport_committed_bundle(adv_committed, BundleLimits::DEFAULT)?;
    assert_eq!(reexported_adv_omitted.archive_bytes, adv_omitted_v1);

    // Divergent anchor at pinned epoch 1 with omitted v1 must fail closed with AnchorDigestMismatch.
    let mut bad_anchor_policy = ok_anchor_policy;
    bad_anchor_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .anchor_floor_checkpoint = Some(FloorCheckpoint {
        tenant_id: t_alpha,
        epoch: 1,
        state_digest: try_sha512(b"divergent-anchor-at-v1")?,
    });
    let mut anchor_fail_sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(&adv_omitted_v1, &bad_anchor_policy, &mut anchor_fail_sink),
        Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch))
    );
    assert_eq!(anchor_fail_sink.stage_calls, 0);
    Ok(())
}

#[test]
fn pinned_crypto_profile_epoch_floor_rejects_genesis_replay_without_caller_policy_override()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "prof-epoch-floor")?;

    let genesis_bundle = export_bundle(&ExportRequest {
        bundle_id: "prof-epoch-genesis".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"genesis-epoch-payload".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    // Even when `expected_crypto_profile == None` and `min_crypto_profile_epoch == 0`, a persisted
    // positive `PinnedTrustRoot::last_crypto_profile_epoch` rejects genesis epoch-0 replay.
    let mut persisted_floor_policy = sample_policy(t_alpha.clone(), &fix, &crypto);
    persisted_floor_policy.expected_crypto_profile = None;
    persisted_floor_policy.min_crypto_profile_epoch = 0;
    persisted_floor_policy
        .pinned_roots
        .get_mut(&ArtifactClass::PolicyBundle)
        .ok_or("missing pinned root")?
        .last_crypto_profile_epoch = 1;
    let mut fail_sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(
            &genesis_bundle.archive_bytes,
            &persisted_floor_policy,
            &mut fail_sink
        ),
        Err(BundleError::MonotonicityViolation {
            detail: "manifest crypto_profile_epoch regressed below pinned cryptographic profile epoch",
        })
    );
    assert_eq!(fail_sink.stage_calls, 0);

    // Exact boundary: epoch 1 matches `last_crypto_profile_epoch == 1`, so the persisted-floor
    // monotonicity check passes and validation advances to governance witness enforcement.
    let epoch1_bundle = export_bundle(&ExportRequest {
        bundle_id: "prof-epoch-one".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha,
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 1,
        crypto_selection_ref: Some(try_sha512(b"prof-epoch-one-selection-ref")?),
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"epoch-one-payload".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix.signers,
        signer: &crypto,
        verifier: &crypto,
    })?;
    let mut boundary_sink = RecordingSink::default();
    assert_eq!(
        verify_and_import_bundle(
            &epoch1_bundle.archive_bytes,
            &persisted_floor_policy,
            &mut boundary_sink,
        ),
        Err(BundleError::TrustChainInvalid {
            detail: "manifest crypto_selection_ref disagrees with verified profile selection",
        })
    );
    assert_eq!(boundary_sink.stage_calls, 0);
    Ok(())
}

#[test]
fn export_bundle_rejects_signer_key_mismatch_against_root_public_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000001")?;
    let fix = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "export-key-mismatch")?;

    // 1. Non-root signer whose metadata (suite, key_id, component algorithms & key_ids) matches
    //    the root spec, but whose private key material does not match the authorized public key.
    let mut bad_signers: Vec<RoleSigningKey> = fix
        .signers
        .iter()
        .map(|s| {
            let signing_keys = s
                .signing_keys
                .iter()
                .enumerate()
                .map(|(i, sk)| {
                    let secret = if s.role == BundleRole::Manifest && i == 0 {
                        b"wrong-manifest-private-key-material".to_vec()
                    } else {
                        sk.secret_key.as_slice().to_vec()
                    };
                    SigningComponentKey {
                        algorithm: sk.algorithm.clone(),
                        key_id: sk.key_id.clone(),
                        secret_key: SecretVec::new(secret),
                    }
                })
                .collect();
            RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys,
                exception_ref: s.exception_ref,
                assurance_label: s.assurance_label,
            }
        })
        .collect();
    let non_root_err = export_bundle(&ExportRequest {
        bundle_id: "export-bad-manifest-key".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"mismatch-obj".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &bad_signers,
        signer: &crypto,
        verifier: &crypto,
    });
    assert_eq!(
        non_root_err,
        Err(BundleError::TrustChainInvalid {
            detail: "exported signature failed verification against TUF root public key",
        })
    );

    // 2. Root rotation where v1 and v2 share the same root key_id but v1 holds a different public
    //    key than v2; signing with v2's private key must fail against v1's prior root spec.
    bad_signers.clear();
    let mut fix_v1 = build_fixture(ArtifactClass::PolicyBundle, 1, 1, 1, "export-rot-prev-v1")?;
    let fix_v2 = build_fixture(ArtifactClass::PolicyBundle, 2, 2, 1, "export-rot-prev-v2")?;
    let v2_root_key_id = fix_v2
        .root
        .roles
        .get(&BundleRole::Root)
        .and_then(|r| r.key_ids.first())
        .cloned()
        .ok_or("missing v2 root key_id")?;
    let v1_orig_key_id = fix_v1
        .root
        .roles
        .get(&BundleRole::Root)
        .and_then(|r| r.key_ids.first())
        .cloned()
        .ok_or("missing v1 root key_id")?;
    let v2_root_spec = fix_v2
        .root
        .keys
        .get(&v2_root_key_id)
        .cloned()
        .ok_or("missing v2 root key spec")?;
    let mut conflicting_v1_spec = v2_root_spec;
    conflicting_v1_spec.components[0].public_key =
        DeterministicTestCrypto::derive_pk("ed25519", b"conflicting-v1-root-secret");
    fix_v1.root.keys.remove(&v1_orig_key_id);
    fix_v1
        .root
        .keys
        .insert(v2_root_key_id.clone(), conflicting_v1_spec);
    fix_v1
        .root
        .roles
        .get_mut(&BundleRole::Root)
        .ok_or("missing v1 root role")?
        .key_ids = vec![v2_root_key_id];

    let rot_err = export_bundle(&ExportRequest {
        bundle_id: "export-bad-rot-prev-key".to_owned(),
        artifact_class: ArtifactClass::PolicyBundle,
        tenant_id: t_alpha,
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix_v1.root, fix_v2.root],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"mismatch-rot-obj".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &fix_v2.signers,
        signer: &crypto,
        verifier: &crypto,
    });
    assert_eq!(
        rot_err,
        Err(BundleError::TrustChainInvalid {
            detail: "exported signature failed verification against TUF root public key",
        })
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Tests both unsigned and self-signed forged pre-pin roots to prove neither enters verified trust_roots while valid round-trips remain byte-identical"
)]
fn pre_pin_unsigned_and_self_signed_forged_roots_never_enter_verified_trust_roots()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000077")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    // Legitimate pinned root v2 and cross-signed rotated successor v3.
    let fix2 = build_fixture(ArtifactClass::TrustUpdate, 2, 2, 2, "pin-v2")?;
    let fix3 = build_fixture(ArtifactClass::TrustUpdate, 3, 3, 3, "rot-v3")?;
    // Forged attacker-controlled v1 root (completely unrelated keys).
    let forged_v1 = build_fixture(ArtifactClass::TrustUpdate, 1, 1, 1, "forged-v1")?;

    let clone_sk = |ks: &[SigningComponentKey]| -> Vec<SigningComponentKey> {
        ks.iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect()
    };

    // Build a valid v2 -> v3 bundle first, then inject forged v1 as pre-pin history (re-signing
    // manifest/targets/snapshot/timestamp with the legitimate active v3 keys).
    let mut v2_v3_signers = Vec::new();
    for s in &fix2.signers {
        if s.role == BundleRole::Root {
            v2_v3_signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: clone_sk(&s.signing_keys),
                exception_ref: None,
                assurance_label: None,
            });
        }
    }
    for s in &fix3.signers {
        v2_v3_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: clone_sk(&s.signing_keys),
            exception_ref: None,
            assurance_label: None,
        });
    }

    let base_exported = export_bundle(&ExportRequest {
        bundle_id: "pre-pin-isolation-01".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix2.root.clone(), fix3.root.clone()],
        timestamp_version: 2,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 2,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 2,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"pinned-v2-payload".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &v2_v3_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let forged_v1_bytes = forged_v1.root.to_mcj1_bytes()?;
    let forged_v1_root_signer = forged_v1
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Root)
        .ok_or("missing forged v1 root signer")?;
    let (forged_sig_path, forged_sig_bytes) = sign_detached_file(
        BundleRole::Root,
        &forged_v1_root_signer.key_id,
        "trust/root/1.json",
        &forged_v1_bytes,
        suite,
        &forged_v1_root_signer.signing_keys,
        &crypto,
    )?;

    let v3_signer_for = |role: BundleRole| -> Result<&RoleSigningKey, Box<dyn std::error::Error>> {
        fix3.signers
            .iter()
            .find(|s| s.role == role)
            .ok_or_else(|| "missing v3 role signer".into())
    };

    let build_archive_with_pre_pin_v1 =
        |include_forged_self_sig: bool| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let parsed = read_mnb1_archive(&base_exported.archive_bytes, BundleLimits::DEFAULT)?;
            let mut map: BTreeMap<String, Vec<u8>> = parsed
                .into_iter()
                .map(|ArchiveEntry { path, content }| (path, content))
                .collect();

            // Inject forged trust/root/1.json and register it in manifest.json.
            map.insert("trust/root/1.json".to_owned(), forged_v1_bytes.clone());
            if include_forged_self_sig {
                map.insert(forged_sig_path.clone(), forged_sig_bytes.clone());
            }

            let mut mf = BundleManifest::from_mcj1_bytes(
                map.get("manifest.json").ok_or("missing manifest")?,
            )?;
            mf.entries.push(ManifestEntry {
                path: "trust/root/1.json".to_owned(),
                size: forged_v1_bytes.len() as u64,
                sha256: try_sha256(&forged_v1_bytes)?,
                sha512: try_sha512(&forged_v1_bytes)?,
                content_kind: EntryContentKind::TrustRoot,
                extra_fields: BTreeMap::new(),
            });
            mf.entries.sort_by(|a, b| a.path.cmp(&b.path));
            let mf_bytes = mf.to_mcj1_bytes()?;
            let mf_sha256 = try_sha256(&mf_bytes)?;
            let mf_sha512 = try_sha512(&mf_bytes)?;
            map.insert("manifest.json".to_owned(), mf_bytes.clone());

            let mut tg = TufTargetsMetadata::from_mcj1_bytes(
                map.get("trust/targets.json").ok_or("missing targets")?,
            )?;
            tg.targets.insert(
                "manifest.json".to_owned(),
                TargetFileDigest {
                    size: mf_bytes.len() as u64,
                    sha256: mf_sha256,
                    sha512: mf_sha512,
                },
            );
            let tg_bytes = tg.to_mcj1_bytes()?;
            map.insert("trust/targets.json".to_owned(), tg_bytes.clone());

            let mut sn = TufSnapshotMetadata::from_mcj1_bytes(
                map.get("trust/snapshot.json").ok_or("missing snapshot")?,
            )?;
            sn.targets_size = tg_bytes.len() as u64;
            sn.targets_sha256 = try_sha256(&tg_bytes)?;
            sn.targets_sha512 = try_sha512(&tg_bytes)?;
            sn.manifest_size = mf_bytes.len() as u64;
            sn.manifest_sha256 = mf_sha256;
            sn.manifest_sha512 = mf_sha512;
            let sn_bytes = sn.to_mcj1_bytes()?;
            map.insert("trust/snapshot.json".to_owned(), sn_bytes.clone());

            let mut ts = TufTimestampMetadata::from_mcj1_bytes(
                map.get("trust/timestamp.json").ok_or("missing timestamp")?,
            )?;
            ts.snapshot_size = sn_bytes.len() as u64;
            ts.snapshot_sha256 = try_sha256(&sn_bytes)?;
            ts.snapshot_sha512 = try_sha512(&sn_bytes)?;
            let ts_bytes = ts.to_mcj1_bytes()?;
            map.insert("trust/timestamp.json".to_owned(), ts_bytes.clone());

            // Re-sign manifest/targets/snapshot/timestamp with legitimate active v3 role signers.
            for (role, target_path, subject) in [
                (BundleRole::Manifest, "manifest.json", mf_bytes.as_slice()),
                (
                    BundleRole::Targets,
                    "trust/targets.json",
                    tg_bytes.as_slice(),
                ),
                (
                    BundleRole::Snapshot,
                    "trust/snapshot.json",
                    sn_bytes.as_slice(),
                ),
                (
                    BundleRole::Timestamp,
                    "trust/timestamp.json",
                    ts_bytes.as_slice(),
                ),
            ] {
                let signer = v3_signer_for(role)?;
                let (sig_path, sig_bytes) = sign_detached_file(
                    role,
                    &signer.key_id,
                    target_path,
                    subject,
                    signer.suite,
                    &signer.signing_keys,
                    &crypto,
                )?;
                map.insert(sig_path, sig_bytes);
            }

            Ok(write_mnb1_archive(
                map.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
                BundleLimits::DEFAULT,
            )?)
        };

    let policy_pinned_v2 = sample_policy(t_alpha, &fix2, &crypto);

    for include_forged_self_sig in [false, true] {
        let archive = build_archive_with_pre_pin_v1(include_forged_self_sig)?;
        let mut sink = RecordingSink::default();
        let imported = verify_and_import_bundle(&archive, &policy_pinned_v2, &mut sink)?;
        assert_eq!(imported.active_root().version, 3);
        let committed = &sink
            .committed
            .as_ref()
            .ok_or("missing committed record")?
            .record;
        // Forged v1 (whether unsigned OR self-signed) MUST NEVER appear in verified `trust_roots`.
        assert!(!committed.trust_roots.contains_key(&1));
        assert_eq!(
            committed.trust_roots.keys().copied().collect::<Vec<_>>(),
            vec![2u64, 3]
        );
        // It is explicitly isolated in `unverified_pre_pin_roots` so lossless re-export stays exact.
        assert_eq!(
            committed
                .unverified_pre_pin_roots
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![1u64]
        );
        assert_eq!(
            committed.unverified_pre_pin_roots.get(&1),
            Some(&forged_v1_bytes)
        );

        let reexported = reexport_committed_bundle(committed, BundleLimits::DEFAULT)?;
        assert_eq!(reexported.archive_bytes, archive);

        // Moving root v1 across the boundary into `trust_roots` (claiming an unverified pre-pin
        // root is verified relative to retained pinned root v2) must fail closed.
        let mut promoted_pre_pin = committed.clone();
        let moved_v1 = promoted_pre_pin
            .unverified_pre_pin_roots
            .remove(&1)
            .ok_or("missing pre-pin v1")?;
        promoted_pre_pin.trust_roots.insert(1, moved_v1);
        assert_eq!(
            reexport_committed_bundle(&promoted_pre_pin, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "committed verified trust root chain does not start at pinned root or immediate successor",
            })
        );

        // Moving pinned root v2 across the boundary into `unverified_pre_pin_roots` must fail closed.
        let mut demoted_pinned = committed.clone();
        let moved_v2 = demoted_pinned
            .trust_roots
            .remove(&2)
            .ok_or("missing verified v2")?;
        demoted_pinned.unverified_pre_pin_roots.insert(2, moved_v2);
        assert_eq!(
            reexport_committed_bundle(&demoted_pinned, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "unverified pre-pin TUF root overlaps or exceeds pinned root version",
            })
        );

        // Omitting pinned root v2 while retaining pre-pin v1 leaves a non-contiguous gap (1 -> 3).
        let mut omitted_pin_with_pre_pin = committed.clone();
        omitted_pin_with_pre_pin.trust_roots.remove(&2);
        assert_eq!(
            reexport_committed_bundle(&omitted_pin_with_pre_pin, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "committed TUF root chain is not strictly contiguous",
            })
        );

        // A signature on pre-pin v1 from pinned v2's key (version 2 is NOT v1's predecessor) must
        // be rejected as undeclared, proving `prev_root` only consults `pinned_root` for `ver == pinned_ver + 1`.
        let v2_root_signer = fix2
            .signers
            .iter()
            .find(|s| s.role == BundleRole::Root)
            .ok_or("missing v2 root signer")?;
        let (bad_v2_on_v1_path, bad_v2_on_v1_bytes) = sign_detached_file(
            BundleRole::Root,
            &v2_root_signer.key_id,
            "trust/root/1.json",
            &forged_v1_bytes,
            v2_root_signer.suite,
            &v2_root_signer.signing_keys,
            &crypto,
        )?;
        let mut v2_signed_v1 = committed.clone();
        v2_signed_v1
            .signatures
            .insert(bad_v2_on_v1_path.clone(), bad_v2_on_v1_bytes);
        assert_eq!(
            reexport_committed_bundle(&v2_signed_v1, BundleLimits::DEFAULT),
            Err(BundleError::UndeclaredEntry {
                path: bad_v2_on_v1_path,
            })
        );
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Exhaustively tests structural tamper rejection in reexport_committed_bundle across roots, TUF commitments, content addresses, and detached signatures"
)]
fn reexport_committed_bundle_rejects_broken_commitments_content_addresses_and_orphan_signatures()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000088")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let fix1 = build_fixture(ArtifactClass::TrustUpdate, 1, 1, 1, "rt-r1")?;
    let fix2 = build_fixture(ArtifactClass::TrustUpdate, 2, 2, 2, "rt-r2")?;
    let clone_sk = |ks: &[SigningComponentKey]| -> Vec<SigningComponentKey> {
        ks.iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect()
    };

    let mut signers = Vec::new();
    for s in &fix1.signers {
        if s.role == BundleRole::Root {
            signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: clone_sk(&s.signing_keys),
                exception_ref: None,
                assurance_label: None,
            });
        }
    }
    for s in &fix2.signers {
        signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: clone_sk(&s.signing_keys),
            exception_ref: None,
            assurance_label: None,
        });
    }

    let original = export_bundle(&ExportRequest {
        bundle_id: "reexport-tamper-matrix".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![fix1.root.clone(), fix2.root.clone()],
        timestamp_version: 1,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 1,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 1,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"committed-reexport-object".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let policy = sample_policy(t_alpha.clone(), &fix1, &crypto);
    let mut sink = RecordingSink::default();
    verify_and_import_bundle(&original.archive_bytes, &policy, &mut sink)?;
    let committed = sink
        .committed
        .as_ref()
        .ok_or("missing committed record")?
        .record
        .clone();
    assert_eq!(
        reexport_committed_bundle(&committed, BundleLimits::DEFAULT)?.archive_bytes,
        original.archive_bytes
    );

    // 1. Unverified pre-pin roots overlapping (==) or exceeding (>) pinned root version.
    for bad_ver in [1u64, 2u64] {
        let mut overlap = committed.clone();
        overlap
            .unverified_pre_pin_roots
            .insert(bad_ver, committed.trust_roots[&1].clone());
        assert_eq!(
            reexport_committed_bundle(&overlap, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "unverified pre-pin TUF root overlaps or exceeds pinned root version",
            })
        );
    }

    // 1b. Retained pinned-root anchor validation (artifact_class, digest binding, archive match,
    // and gap beyond pinned_ver + 1).
    let mut bad_pinned_class = committed.clone();
    bad_pinned_class.pinned_root.artifact_class = ArtifactClass::PolicyBundle;
    assert_eq!(
        reexport_committed_bundle(&bad_pinned_class, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed pinned TUF root artifact_class disagrees with manifest",
        })
    );

    let mut bad_pinned_sha = committed.clone();
    bad_pinned_sha.pinned_root_sha512 = try_sha512(b"tampered-pinned-root-digest")?;
    assert_eq!(
        reexport_committed_bundle(&bad_pinned_sha, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed pinned TUF root canonical digest disagrees with pinned_root_sha512",
        })
    );

    let mut bad_archive_pinned_bytes = committed.clone();
    let mut r1_divergent = fix1.root.clone();
    r1_divergent.expires_at_epoch_secs += 60;
    bad_archive_pinned_bytes
        .trust_roots
        .insert(1, r1_divergent.to_mcj1_bytes()?);
    assert_eq!(
        reexport_committed_bundle(&bad_archive_pinned_bytes, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "archive root at pinned version diverges from pinned digest",
        })
    );

    let fix3_gap = build_fixture(ArtifactClass::TrustUpdate, 3, 3, 3, "rt-r3-skip-base")?;
    let mut skipped_from_pin = committed.clone();
    skipped_from_pin.trust_roots.clear();
    skipped_from_pin
        .trust_roots
        .insert(3, fix3_gap.root.to_mcj1_bytes()?);
    assert_eq!(
        reexport_committed_bundle(&skipped_from_pin, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed verified trust root chain does not start at pinned root or immediate successor",
        })
    );

    // 2. Root artifact_class disagrees with manifest.
    let mut wrong_class = committed.clone();
    let mut r1_wrong_class = fix1.root.clone();
    r1_wrong_class.artifact_class = ArtifactClass::PolicyBundle;
    wrong_class
        .trust_roots
        .insert(1, r1_wrong_class.to_mcj1_bytes()?);
    assert_eq!(
        reexport_committed_bundle(&wrong_class, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed TUF root artifact_class disagrees with manifest",
        })
    );

    // 3. Non-contiguous root chain (1 -> 3 skipping 2).
    let fix3 = build_fixture(ArtifactClass::TrustUpdate, 3, 3, 3, "rt-r3-gap")?;
    let mut non_contig = committed.clone();
    non_contig.trust_roots.remove(&2);
    non_contig.trust_roots.insert(3, fix3.root.to_mcj1_bytes()?);
    assert_eq!(
        reexport_committed_bundle(&non_contig, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed TUF root chain is not strictly contiguous",
        })
    );

    // 4. Broken timestamp -> snapshot commitments (size, sha256, sha512, version).
    for mode in 0u8..4 {
        let mut bad = committed.clone();
        let mut ts = TufTimestampMetadata::from_mcj1_bytes(&bad.timestamp_bytes)?;
        match mode {
            0 => ts.snapshot_size += 1,
            1 => ts.snapshot_sha256 = try_sha256(b"tampered-snap-256")?,
            2 => ts.snapshot_sha512 = try_sha512(b"tampered-snap-512")?,
            _ => ts.snapshot_version += 1,
        }
        bad.timestamp_bytes = ts.to_mcj1_bytes()?;
        let res = reexport_committed_bundle(&bad, BundleLimits::DEFAULT);
        if mode < 3 {
            assert_eq!(
                res,
                Err(BundleError::DigestMismatch {
                    path: "trust/snapshot.json".to_owned(),
                })
            );
        } else {
            assert_eq!(
                res,
                Err(BundleError::TrustChainInvalid {
                    detail: "TUF snapshot version disagrees with timestamp",
                })
            );
        }
    }

    // 5. Broken snapshot -> targets and snapshot -> manifest commitments (each field independently).
    for mode in 0u8..7 {
        let mut bad = committed.clone();
        let mut sn = TufSnapshotMetadata::from_mcj1_bytes(&bad.snapshot_bytes)?;
        match mode {
            0 => sn.targets_size += 1,
            1 => sn.targets_sha256 = try_sha256(b"tampered-tg-256")?,
            2 => sn.targets_sha512 = try_sha512(b"tampered-tg-512")?,
            3 => sn.targets_version += 1,
            4 => sn.manifest_size += 1,
            5 => sn.manifest_sha256 = try_sha256(b"tampered-mf-256")?,
            _ => sn.manifest_sha512 = try_sha512(b"tampered-mf-512")?,
        }
        bad.snapshot_bytes = sn.to_mcj1_bytes()?;
        // Keep timestamp -> snapshot consistent so the snapshot -> targets/manifest check fires.
        let mut ts = TufTimestampMetadata::from_mcj1_bytes(&bad.timestamp_bytes)?;
        ts.snapshot_size = bad.snapshot_bytes.len() as u64;
        ts.snapshot_sha256 = try_sha256(&bad.snapshot_bytes)?;
        ts.snapshot_sha512 = try_sha512(&bad.snapshot_bytes)?;
        bad.timestamp_bytes = ts.to_mcj1_bytes()?;

        let res = reexport_committed_bundle(&bad, BundleLimits::DEFAULT);
        match mode {
            0..=2 => assert_eq!(
                res,
                Err(BundleError::DigestMismatch {
                    path: "trust/targets.json".to_owned(),
                })
            ),
            3 => assert_eq!(
                res,
                Err(BundleError::TrustChainInvalid {
                    detail: "TUF targets version disagrees with snapshot",
                })
            ),
            _ => assert_eq!(
                res,
                Err(BundleError::DigestMismatch {
                    path: "manifest.json".to_owned(),
                })
            ),
        }
    }

    // Helper to keep timestamp -> snapshot -> targets digests synchronized when testing targets
    // commitments or object bijection.
    let sync_snapshot_and_timestamp =
        |rec: &mut CommittedBundleRecord| -> Result<(), Box<dyn std::error::Error>> {
            let mut sn = TufSnapshotMetadata::from_mcj1_bytes(&rec.snapshot_bytes)?;
            sn.targets_size = rec.targets_bytes.len() as u64;
            sn.targets_sha256 = try_sha256(&rec.targets_bytes)?;
            sn.targets_sha512 = try_sha512(&rec.targets_bytes)?;
            sn.manifest_size = rec.manifest_bytes.len() as u64;
            sn.manifest_sha256 = try_sha256(&rec.manifest_bytes)?;
            sn.manifest_sha512 = try_sha512(&rec.manifest_bytes)?;
            rec.snapshot_bytes = sn.to_mcj1_bytes()?;

            let mut ts = TufTimestampMetadata::from_mcj1_bytes(&rec.timestamp_bytes)?;
            ts.snapshot_size = rec.snapshot_bytes.len() as u64;
            ts.snapshot_sha256 = try_sha256(&rec.snapshot_bytes)?;
            ts.snapshot_sha512 = try_sha512(&rec.snapshot_bytes)?;
            rec.timestamp_bytes = ts.to_mcj1_bytes()?;
            Ok(())
        };

    // 6. Broken targets -> manifest commitment (missing, size, sha256, sha512).
    for mode in 0u8..4 {
        let mut bad = committed.clone();
        let mut tg = TufTargetsMetadata::from_mcj1_bytes(&bad.targets_bytes)?;
        match mode {
            0 => {
                tg.targets.remove("manifest.json");
            }
            1 => {
                if let Some(m) = tg.targets.get_mut("manifest.json") {
                    m.size += 1;
                }
            }
            2 => {
                if let Some(m) = tg.targets.get_mut("manifest.json") {
                    m.sha256 = try_sha256(b"wrong-tg-mf-256")?;
                }
            }
            _ => {
                if let Some(m) = tg.targets.get_mut("manifest.json") {
                    m.sha512 = try_sha512(b"wrong-tg-mf-512")?;
                }
            }
        }
        bad.targets_bytes = tg.to_mcj1_bytes()?;
        sync_snapshot_and_timestamp(&mut bad)?;
        let res = reexport_committed_bundle(&bad, BundleLimits::DEFAULT);
        if mode == 0 {
            assert_eq!(
                res,
                Err(BundleError::TrustChainInvalid {
                    detail: "TUF targets missing manifest.json commitment",
                })
            );
        } else {
            assert_eq!(
                res,
                Err(BundleError::DigestMismatch {
                    path: "manifest.json".to_owned(),
                })
            );
        }
    }

    // 7. Content-address mismatch: path hex disagrees with payload SHA-256 even when manifest and
    // targets match the payload bytes.
    let obj_path = committed
        .objects
        .keys()
        .next()
        .ok_or("missing object")?
        .clone();
    {
        let mut bad_cas = committed.clone();
        let swapped_bytes = b"different-payload-for-same-path".to_vec();
        bad_cas
            .objects
            .insert(obj_path.clone(), swapped_bytes.clone());

        let mut mf = BundleManifest::from_mcj1_bytes(&bad_cas.manifest_bytes)?;
        if let Some(e) = mf.entries.iter_mut().find(|e| e.path == obj_path) {
            e.size = swapped_bytes.len() as u64;
            e.sha256 = try_sha256(&swapped_bytes)?;
            e.sha512 = try_sha512(&swapped_bytes)?;
        }
        bad_cas.manifest_bytes = mf.to_mcj1_bytes()?;
        bad_cas.manifest_sha512 = try_sha512(&bad_cas.manifest_bytes)?;

        let mut tg = TufTargetsMetadata::from_mcj1_bytes(&bad_cas.targets_bytes)?;
        tg.targets.insert(
            "manifest.json".to_owned(),
            TargetFileDigest {
                size: bad_cas.manifest_bytes.len() as u64,
                sha256: try_sha256(&bad_cas.manifest_bytes)?,
                sha512: bad_cas.manifest_sha512,
            },
        );
        tg.targets.insert(
            obj_path.clone(),
            TargetFileDigest {
                size: swapped_bytes.len() as u64,
                sha256: try_sha256(&swapped_bytes)?,
                sha512: try_sha512(&swapped_bytes)?,
            },
        );
        bad_cas.targets_bytes = tg.to_mcj1_bytes()?;
        sync_snapshot_and_timestamp(&mut bad_cas)?;

        assert!(matches!(
            reexport_committed_bundle(&bad_cas, BundleLimits::DEFAULT),
            Err(BundleError::DigestMismatch { path }) if path.starts_with("objects/sha256/")
        ));
    }

    // 8. Broken targets <-> objects bijection: object missing from targets, digest mismatch in
    // targets, and extra undeclared object in targets.
    {
        let mut missing_in_targets = committed.clone();
        let mut tg = TufTargetsMetadata::from_mcj1_bytes(&missing_in_targets.targets_bytes)?;
        tg.targets.remove(&obj_path);
        missing_in_targets.targets_bytes = tg.to_mcj1_bytes()?;
        sync_snapshot_and_timestamp(&mut missing_in_targets)?;
        assert!(matches!(
            reexport_committed_bundle(&missing_in_targets, BundleLimits::DEFAULT),
            Err(BundleError::UndeclaredEntry { path }) if path.starts_with("objects/sha256/")
        ));

        let mut mismatched_in_targets = committed.clone();
        let mut tg2 = TufTargetsMetadata::from_mcj1_bytes(&mismatched_in_targets.targets_bytes)?;
        if let Some(d) = tg2.targets.get_mut(&obj_path) {
            d.sha512 = try_sha512(b"wrong-target-obj-digest")?;
        }
        mismatched_in_targets.targets_bytes = tg2.to_mcj1_bytes()?;
        sync_snapshot_and_timestamp(&mut mismatched_in_targets)?;
        assert!(matches!(
            reexport_committed_bundle(&mismatched_in_targets, BundleLimits::DEFAULT),
            Err(BundleError::DigestMismatch { path }) if path.starts_with("objects/sha256/")
        ));

        let mut extra_in_targets = committed.clone();
        let mut tg3 = TufTargetsMetadata::from_mcj1_bytes(&extra_in_targets.targets_bytes)?;
        let ghost_path = format!("objects/sha256/{}", try_sha256(b"ghost-object")?.to_hex());
        tg3.targets.insert(
            ghost_path,
            TargetFileDigest {
                size: 12,
                sha256: try_sha256(b"ghost-object")?,
                sha512: try_sha512(b"ghost-object")?,
            },
        );
        extra_in_targets.targets_bytes = tg3.to_mcj1_bytes()?;
        sync_snapshot_and_timestamp(&mut extra_in_targets)?;
        assert!(matches!(
            reexport_committed_bundle(&extra_in_targets, BundleLimits::DEFAULT),
            Err(BundleError::MissingEntry { path }) if path.starts_with("objects/sha256/")
        ));
    }

    // 9. Detached signature structural binding & anti-orphan checks.
    let ts_sig_path = committed
        .signatures
        .keys()
        .find(|p| p.starts_with("signatures/timestamp/"))
        .ok_or("missing timestamp signature")?
        .clone();
    let ts_sig_orig = DetachedSignatureFile::from_mcj1_bytes(&committed.signatures[&ts_sig_path])?;

    // 9a. role mismatch, key_id mismatch, domain mismatch, target_path mismatch, subject_sha256
    // mismatch, subject_sha512 mismatch.
    for (mode, expected) in [
        (
            0u8,
            BundleError::TrustChainInvalid {
                detail: "detached signature file role or key_id disagrees with path",
            },
        ),
        (
            1u8,
            BundleError::TrustChainInvalid {
                detail: "detached signature file role or key_id disagrees with path",
            },
        ),
        (
            2u8,
            BundleError::TrustChainInvalid {
                detail: "detached signature domain disagrees with role",
            },
        ),
        (
            3u8,
            BundleError::TrustChainInvalid {
                detail: "detached signature path disagrees with target_path",
            },
        ),
        (
            4u8,
            BundleError::DigestMismatch {
                path: "trust/timestamp.json".to_owned(),
            },
        ),
        (
            5u8,
            BundleError::DigestMismatch {
                path: "trust/timestamp.json".to_owned(),
            },
        ),
    ] {
        let mut bad = committed.clone();
        let mut sig = ts_sig_orig.clone();
        match mode {
            0 => sig.role = BundleRole::Snapshot,
            1 => sig.key_id = "other-key".to_owned(),
            2 => sig.domain = SignatureDomain::TrustRootUpdate,
            3 => sig.target_path = "trust/snapshot.json".to_owned(),
            4 => sig.subject_sha256 = try_sha256(b"wrong-subject-256")?,
            _ => sig.subject_sha512 = try_sha512(b"wrong-subject-512")?,
        }
        bad.signatures
            .insert(ts_sig_path.clone(), sig.to_mcj1_bytes()?);
        assert_eq!(
            reexport_committed_bundle(&bad, BundleLimits::DEFAULT),
            Err(expected)
        );
    }

    // 9b. Orphan signature for non-existent root version, unauthorized non-root signature, and
    // unauthorized root signature on an existing root version.
    let (_, rogue_sk) = make_keypair("rogue-orphan", suite, "rogue-orphan-seed");
    let (orphan_root_ver_path, orphan_root_ver_bytes) = sign_detached_file(
        BundleRole::Root,
        "rogue-orphan",
        "trust/root/99.json",
        b"{}",
        suite,
        &rogue_sk,
        &crypto,
    )?;
    let mut bad_orphan_ver = committed.clone();
    bad_orphan_ver
        .signatures
        .insert(orphan_root_ver_path.clone(), orphan_root_ver_bytes);
    assert_eq!(
        reexport_committed_bundle(&bad_orphan_ver, BundleLimits::DEFAULT),
        Err(BundleError::UndeclaredEntry {
            path: orphan_root_ver_path,
        })
    );

    let (orphan_ts_path, orphan_ts_bytes) = sign_detached_file(
        BundleRole::Timestamp,
        "rogue-orphan",
        "trust/timestamp.json",
        &committed.timestamp_bytes,
        suite,
        &rogue_sk,
        &crypto,
    )?;
    let mut bad_orphan_ts = committed.clone();
    bad_orphan_ts
        .signatures
        .insert(orphan_ts_path.clone(), orphan_ts_bytes);
    assert_eq!(
        reexport_committed_bundle(&bad_orphan_ts, BundleLimits::DEFAULT),
        Err(BundleError::UndeclaredEntry {
            path: orphan_ts_path,
        })
    );

    let (orphan_r2_path, orphan_r2_bytes) = sign_detached_file(
        BundleRole::Root,
        "rogue-orphan",
        "trust/root/2.json",
        &committed.trust_roots[&2],
        suite,
        &rogue_sk,
        &crypto,
    )?;
    let mut bad_orphan_r2 = committed.clone();
    bad_orphan_r2
        .signatures
        .insert(orphan_r2_path.clone(), orphan_r2_bytes);
    assert_eq!(
        reexport_committed_bundle(&bad_orphan_r2, BundleLimits::DEFAULT),
        Err(BundleError::UndeclaredEntry {
            path: orphan_r2_path,
        })
    );

    // 9c. Missing non-root signature fails role threshold; missing prior or new root signature on
    // a verified rotation fails root rotation threshold.
    let mut missing_ts_sig = committed.clone();
    missing_ts_sig.signatures.remove(&ts_sig_path);
    assert_eq!(
        reexport_committed_bundle(&missing_ts_sig, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed signatures do not satisfy TUF role threshold",
        })
    );

    for missing_root_sig in [
        "signatures/root/2/root-k1-rt-r1.json",
        "signatures/root/2/root-k1-rt-r2.json",
    ] {
        let mut bad_rot = committed.clone();
        bad_rot.signatures.remove(missing_root_sig);
        assert_eq!(
            reexport_committed_bundle(&bad_rot, BundleLimits::DEFAULT),
            Err(BundleError::TrustChainInvalid {
                detail: "committed signatures do not satisfy TUF root rotation threshold",
            })
        );
    }

    // 9d. Base pinned root with zero root signatures is permitted (matching import.rs), whereas
    // base pinned root with an incomplete signature set fails the base root threshold.
    let mut unsigned_base_root = committed.clone();
    unsigned_base_root
        .signatures
        .retain(|p, _| !p.starts_with("signatures/root/1/"));
    assert!(reexport_committed_bundle(&unsigned_base_root, BundleLimits::DEFAULT).is_ok());

    let mut partial_base_root = committed.clone();
    let mut r1_t2 = fix1.root.clone();
    let (extra_rk_spec, _) = make_keypair("root-k2-rt-r1", suite, "rt-r1-k2");
    r1_t2.keys.insert("root-k2-rt-r1".to_owned(), extra_rk_spec);
    if let Some(root_role) = r1_t2.roles.get_mut(&BundleRole::Root) {
        root_role.key_ids.push("root-k2-rt-r1".to_owned());
        root_role.key_ids.sort();
        root_role.threshold = 2;
    }
    let r1_t2_bytes = r1_t2.to_mcj1_bytes()?;
    partial_base_root.pinned_root = r1_t2;
    partial_base_root.pinned_root_sha512 = try_sha512(&r1_t2_bytes)?;
    partial_base_root.trust_roots.insert(1, r1_t2_bytes.clone());
    // Keep manifest/targets/snapshot/timestamp + r1 sig aligned with r1_t2_bytes so only the base
    // root threshold check triggers.
    let mut mf = BundleManifest::from_mcj1_bytes(&partial_base_root.manifest_bytes)?;
    if let Some(e) = mf
        .entries
        .iter_mut()
        .find(|e| e.path == "trust/root/1.json")
    {
        e.size = r1_t2_bytes.len() as u64;
        e.sha256 = try_sha256(&r1_t2_bytes)?;
        e.sha512 = try_sha512(&r1_t2_bytes)?;
    }
    partial_base_root.manifest_bytes = mf.to_mcj1_bytes()?;
    partial_base_root.manifest_sha512 = try_sha512(&partial_base_root.manifest_bytes)?;
    let mut tg = TufTargetsMetadata::from_mcj1_bytes(&partial_base_root.targets_bytes)?;
    tg.targets.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: partial_base_root.manifest_bytes.len() as u64,
            sha256: try_sha256(&partial_base_root.manifest_bytes)?,
            sha512: partial_base_root.manifest_sha512,
        },
    );
    partial_base_root.targets_bytes = tg.to_mcj1_bytes()?;
    sync_snapshot_and_timestamp(&mut partial_base_root)?;
    // Re-bind detached signature subject digests to the updated metadata bytes.
    for (sig_path, sig_bytes) in &mut partial_base_root.signatures {
        let mut sig = DetachedSignatureFile::from_mcj1_bytes(sig_bytes)?;
        let subject: &[u8] = match sig.target_path.as_str() {
            "manifest.json" => &partial_base_root.manifest_bytes,
            "trust/timestamp.json" => &partial_base_root.timestamp_bytes,
            "trust/snapshot.json" => &partial_base_root.snapshot_bytes,
            "trust/targets.json" => &partial_base_root.targets_bytes,
            "trust/root/1.json" => &r1_t2_bytes,
            "trust/root/2.json" => &partial_base_root.trust_roots[&2],
            other => return Err(format!("unexpected sig target {other} ({sig_path})").into()),
        };
        sig.subject_sha256 = try_sha256(subject)?;
        sig.subject_sha512 = try_sha512(subject)?;
        *sig_bytes = sig.to_mcj1_bytes()?;
    }
    assert_eq!(
        reexport_committed_bundle(&partial_base_root, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed signatures do not satisfy base TUF root threshold",
        })
    );

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Covers import-to-re-export signature ownership parity across unsigned/self-signed pre-pin history, consecutive pre-pin roots, and verified rotations above the pin"
)]
fn reexport_preserves_import_root_signature_ownership_at_or_below_pin()
-> Result<(), Box<dyn std::error::Error>> {
    let crypto = DeterministicTestCrypto;
    let t_alpha = tenant("01941000-0000-7000-8000-000000000088")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

    let make_custom_keypair = |comp_prefix: &str, seed: &str| {
        let mut trusted = Vec::new();
        let mut signing = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let comp_id = format!("{comp_prefix}-c{idx}");
            let sk = format!("secret-{seed}-{alg}-{idx}").into_bytes();
            let pk = DeterministicTestCrypto::derive_pk(alg, &sk);
            trusted.push(TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: comp_id.clone(),
                public_key: pk,
            });
            signing.push(SigningComponentKey {
                algorithm: alg.to_owned(),
                key_id: comp_id,
                secret_key: SecretVec::new(sk),
            });
        }
        (
            TufKeySpec {
                suite,
                components: trusted,
            },
            signing,
        )
    };

    let build_shared_logical_root_fixture =
        |version: u64,
         floor: u64,
         rev: u64,
         seed_suffix: &str,
         extra_root_key: Option<(&str, &str)>|
         -> Result<TestBundleFixture, Box<dyn std::error::Error>> {
            let mut base =
                build_fixture(ArtifactClass::TrustUpdate, version, floor, rev, seed_suffix)?;
            let old_root_key_id = format!("root-k1-{seed_suffix}");
            base.root.keys.remove(&old_root_key_id);
            base.signers.retain(|s| s.role != BundleRole::Root);

            let (shared_spec, shared_sk) = make_custom_keypair(
                &format!("shared-comp-{seed_suffix}"),
                &format!("shared-seed-{seed_suffix}"),
            );
            base.root.keys.insert("root-shared".to_owned(), shared_spec);
            let mut root_key_ids = vec!["root-shared".to_owned()];
            base.signers.push(RoleSigningKey {
                role: BundleRole::Root,
                key_id: "root-shared".to_owned(),
                suite,
                signing_keys: shared_sk,
                exception_ref: None,
                assurance_label: None,
            });

            if let Some((extra_id, extra_prefix)) = extra_root_key {
                let (extra_spec, extra_sk) =
                    make_custom_keypair(extra_prefix, &format!("extra-{extra_prefix}"));
                base.root.keys.insert(extra_id.to_owned(), extra_spec);
                root_key_ids.push(extra_id.to_owned());
                base.signers.push(RoleSigningKey {
                    role: BundleRole::Root,
                    key_id: extra_id.to_owned(),
                    suite,
                    signing_keys: extra_sk,
                    exception_ref: None,
                    assurance_label: None,
                });
            }

            base.root.roles.insert(
                BundleRole::Root,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: root_key_ids,
                },
            );
            base.root_sha512 = try_sha512(&base.root.to_mcj1_bytes()?)?;
            Ok(base)
        };

    let clone_sk = |ks: &[SigningComponentKey]| -> Vec<SigningComponentKey> {
        ks.iter()
            .map(|k| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect()
    };

    let rebuild_archive_with_pre_pin_roots = |base_archive: &[u8],
                                              extra_roots: &[(u64, &[u8])],
                                              extra_sigs: &[(String, Vec<u8>)],
                                              active_fix: &TestBundleFixture|
     -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let parsed = read_mnb1_archive(base_archive, BundleLimits::DEFAULT)?;
        let mut map: BTreeMap<String, Vec<u8>> = parsed
            .into_iter()
            .map(|ArchiveEntry { path, content }| (path, content))
            .collect();

        let mut mf =
            BundleManifest::from_mcj1_bytes(map.get("manifest.json").ok_or("missing manifest")?)?;
        for &(ver, root_bytes) in extra_roots {
            let root_path = format!("trust/root/{ver}.json");
            map.insert(root_path.clone(), root_bytes.to_vec());
            mf.entries.push(ManifestEntry {
                path: root_path,
                size: root_bytes.len() as u64,
                sha256: try_sha256(root_bytes)?,
                sha512: try_sha512(root_bytes)?,
                content_kind: EntryContentKind::TrustRoot,
                extra_fields: BTreeMap::new(),
            });
        }
        for (sig_path, sig_bytes) in extra_sigs {
            map.insert(sig_path.clone(), sig_bytes.clone());
        }

        mf.entries.sort_by(|a, b| a.path.cmp(&b.path));
        let mf_bytes = mf.to_mcj1_bytes()?;
        let mf_sha256 = try_sha256(&mf_bytes)?;
        let mf_sha512 = try_sha512(&mf_bytes)?;
        map.insert("manifest.json".to_owned(), mf_bytes.clone());

        let mut tg = TufTargetsMetadata::from_mcj1_bytes(
            map.get("trust/targets.json").ok_or("missing targets")?,
        )?;
        tg.targets.insert(
            "manifest.json".to_owned(),
            TargetFileDigest {
                size: mf_bytes.len() as u64,
                sha256: mf_sha256,
                sha512: mf_sha512,
            },
        );
        let tg_bytes = tg.to_mcj1_bytes()?;
        map.insert("trust/targets.json".to_owned(), tg_bytes.clone());

        let mut sn = TufSnapshotMetadata::from_mcj1_bytes(
            map.get("trust/snapshot.json").ok_or("missing snapshot")?,
        )?;
        sn.targets_size = tg_bytes.len() as u64;
        sn.targets_sha256 = try_sha256(&tg_bytes)?;
        sn.targets_sha512 = try_sha512(&tg_bytes)?;
        sn.manifest_size = mf_bytes.len() as u64;
        sn.manifest_sha256 = mf_sha256;
        sn.manifest_sha512 = mf_sha512;
        let sn_bytes = sn.to_mcj1_bytes()?;
        map.insert("trust/snapshot.json".to_owned(), sn_bytes.clone());

        let mut ts = TufTimestampMetadata::from_mcj1_bytes(
            map.get("trust/timestamp.json").ok_or("missing timestamp")?,
        )?;
        ts.snapshot_size = sn_bytes.len() as u64;
        ts.snapshot_sha256 = try_sha256(&sn_bytes)?;
        ts.snapshot_sha512 = try_sha512(&sn_bytes)?;
        let ts_bytes = ts.to_mcj1_bytes()?;
        map.insert("trust/timestamp.json".to_owned(), ts_bytes.clone());

        for (role, target_path, subject) in [
            (BundleRole::Manifest, "manifest.json", mf_bytes.as_slice()),
            (
                BundleRole::Targets,
                "trust/targets.json",
                tg_bytes.as_slice(),
            ),
            (
                BundleRole::Snapshot,
                "trust/snapshot.json",
                sn_bytes.as_slice(),
            ),
            (
                BundleRole::Timestamp,
                "trust/timestamp.json",
                ts_bytes.as_slice(),
            ),
        ] {
            let signer = active_fix
                .signers
                .iter()
                .find(|s| s.role == role)
                .ok_or("missing active role signer")?;
            let (sig_path, sig_bytes) = sign_detached_file(
                role,
                &signer.key_id,
                target_path,
                subject,
                signer.suite,
                &signer.signing_keys,
                &crypto,
            )?;
            map.insert(sig_path, sig_bytes);
        }

        Ok(write_mnb1_archive(
            map.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
            BundleLimits::DEFAULT,
        )?)
    };

    // Case 1: Pinned root v2 and pre-pin v1 reuse logical key_id `root-shared` with different
    // component identities (both unsigned and self-signed pre-pin v1 history).
    let pre_v1 = build_shared_logical_root_fixture(
        1,
        1,
        1,
        "own-v1",
        Some(("root-v1-only", "v1-only-comp")),
    )?;
    let pin_v2 = build_shared_logical_root_fixture(2, 2, 2, "own-v2", None)?;
    let rot_v3 = build_fixture(ArtifactClass::TrustUpdate, 3, 3, 3, "own-v3")?;

    let mut v2_v3_signers = Vec::new();
    for s in &pin_v2.signers {
        if s.role == BundleRole::Root {
            v2_v3_signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: clone_sk(&s.signing_keys),
                exception_ref: None,
                assurance_label: None,
            });
        }
    }
    for s in &rot_v3.signers {
        v2_v3_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: clone_sk(&s.signing_keys),
            exception_ref: None,
            assurance_label: None,
        });
    }
    let base_v2_v3 = export_bundle(&ExportRequest {
        bundle_id: "ownership-v1-v2-v3".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![pin_v2.root.clone(), rot_v3.root.clone()],
        timestamp_version: 2,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 2,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 2,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"ownership-pinned-v2".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &v2_v3_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let pre_v1_bytes = pre_v1.root.to_mcj1_bytes()?;
    let pre_v1_shared_signer = pre_v1
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Root && s.key_id == "root-shared")
        .ok_or("missing pre_v1 root-shared signer")?;
    let pre_v1_only_signer = pre_v1
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Root && s.key_id == "root-v1-only")
        .ok_or("missing pre_v1 root-v1-only signer")?;
    let pre_v1_self_sig = sign_detached_file(
        BundleRole::Root,
        &pre_v1_shared_signer.key_id,
        "trust/root/1.json",
        &pre_v1_bytes,
        suite,
        &pre_v1_shared_signer.signing_keys,
        &crypto,
    )?;

    let policy_pin_v2 = sample_policy(t_alpha.clone(), &pin_v2, &crypto);
    for include_self_sig in [false, true] {
        let extra_sigs = if include_self_sig {
            vec![pre_v1_self_sig.clone()]
        } else {
            Vec::new()
        };
        let archive = rebuild_archive_with_pre_pin_roots(
            &base_v2_v3.archive_bytes,
            &[(1, &pre_v1_bytes)],
            &extra_sigs,
            &rot_v3,
        )?;
        let mut sink = RecordingSink::default();
        let imported = verify_and_import_bundle(&archive, &policy_pin_v2, &mut sink)?;
        assert_eq!(imported.active_root().version, 3);
        let committed = &sink
            .committed
            .as_ref()
            .ok_or("missing committed record")?
            .record;
        let reexported = reexport_committed_bundle(committed, BundleLimits::DEFAULT)?;
        assert_eq!(reexported.archive_bytes, archive);
    }

    // Case 2: Consecutive pre-pin roots v1 -> v2 below pinned v3 reuse logical key_id `root-shared`
    // with distinct component identities on every version, plus a predecessor-only signature
    // (`root-v1-only`) on pre-pin v2.
    let pre_v2 = build_shared_logical_root_fixture(2, 2, 2, "consec-v2", None)?;
    let pin_v3 = build_shared_logical_root_fixture(3, 3, 3, "consec-v3", None)?;
    let rot_v4 = build_fixture(ArtifactClass::TrustUpdate, 4, 4, 4, "consec-v4")?;

    let mut v3_v4_signers = Vec::new();
    for s in &pin_v3.signers {
        if s.role == BundleRole::Root {
            v3_v4_signers.push(RoleSigningKey {
                role: s.role,
                key_id: s.key_id.clone(),
                suite: s.suite,
                signing_keys: clone_sk(&s.signing_keys),
                exception_ref: None,
                assurance_label: None,
            });
        }
    }
    for s in &rot_v4.signers {
        v3_v4_signers.push(RoleSigningKey {
            role: s.role,
            key_id: s.key_id.clone(),
            suite: s.suite,
            signing_keys: clone_sk(&s.signing_keys),
            exception_ref: None,
            assurance_label: None,
        });
    }
    let base_v3_v4 = export_bundle(&ExportRequest {
        bundle_id: "ownership-v1-v2-v3-v4".to_owned(),
        artifact_class: ArtifactClass::TrustUpdate,
        tenant_id: t_alpha.clone(),
        created_at_epoch_secs: NOW_EPOCH,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        crypto_profile_epoch: 0,
        crypto_selection_ref: None,
        payload_class: PayloadClass::Unprotected,
        root_chain: vec![pin_v3.root.clone(), rot_v4.root.clone()],
        timestamp_version: 3,
        timestamp_expires_at_epoch_secs: EXPIRES_EPOCH,
        snapshot_version: 3,
        snapshot_expires_at_epoch_secs: EXPIRES_EPOCH,
        targets_version: 3,
        targets_expires_at_epoch_secs: EXPIRES_EPOCH,
        objects: vec![ExportObject {
            algorithm: ObjectDigestAlgorithm::Sha256,
            content_kind: EntryContentKind::Object,
            data: b"ownership-consecutive-pre-pin".to_vec(),
            extra_fields: BTreeMap::new(),
        }],
        manifest_extra_fields: BTreeMap::new(),
        limits: BundleLimits::DEFAULT,
        role_signers: &v3_v4_signers,
        signer: &crypto,
        verifier: &crypto,
    })?;

    let pre_v2_bytes = pre_v2.root.to_mcj1_bytes()?;
    let pre_v2_shared_signer = pre_v2
        .signers
        .iter()
        .find(|s| s.role == BundleRole::Root && s.key_id == "root-shared")
        .ok_or("missing pre_v2 root-shared signer")?;
    let pre_v2_self_sig = sign_detached_file(
        BundleRole::Root,
        &pre_v2_shared_signer.key_id,
        "trust/root/2.json",
        &pre_v2_bytes,
        suite,
        &pre_v2_shared_signer.signing_keys,
        &crypto,
    )?;
    let pre_v2_prev_only_sig = sign_detached_file(
        BundleRole::Root,
        &pre_v1_only_signer.key_id,
        "trust/root/2.json",
        &pre_v2_bytes,
        suite,
        &pre_v1_only_signer.signing_keys,
        &crypto,
    )?;

    let archive_consec = rebuild_archive_with_pre_pin_roots(
        &base_v3_v4.archive_bytes,
        &[(1, &pre_v1_bytes), (2, &pre_v2_bytes)],
        &[
            pre_v1_self_sig,
            pre_v2_self_sig.clone(),
            pre_v2_prev_only_sig.clone(),
        ],
        &rot_v4,
    )?;
    let policy_pin_v3 = sample_policy(t_alpha, &pin_v3, &crypto);
    let mut consec_sink = RecordingSink::default();
    let imported_consec =
        verify_and_import_bundle(&archive_consec, &policy_pin_v3, &mut consec_sink)?;
    assert_eq!(imported_consec.active_root().version, 4);
    let committed_consec = &consec_sink
        .committed
        .as_ref()
        .ok_or("missing consecutive committed record")?
        .record;
    assert_eq!(
        committed_consec
            .unverified_pre_pin_roots
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![1u64, 2]
    );
    assert_eq!(
        committed_consec
            .trust_roots
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![3u64, 4]
    );
    let reexported_consec = reexport_committed_bundle(committed_consec, BundleLimits::DEFAULT)?;
    assert_eq!(reexported_consec.archive_bytes, archive_consec);

    // Pre-pin v2 signature owned by v2 (`root-shared`) must still match v2's component identity
    // (forging v1's component identity under v2's logical key_id fails closed).
    let mut bad_cur_pre_pin = committed_consec.clone();
    let (v1_as_v2_path, v1_as_v2_bytes) = sign_detached_file(
        BundleRole::Root,
        "root-shared",
        "trust/root/2.json",
        &pre_v2_bytes,
        suite,
        &pre_v1_shared_signer.signing_keys,
        &crypto,
    )?;
    bad_cur_pre_pin
        .signatures
        .insert(v1_as_v2_path, v1_as_v2_bytes);
    assert_eq!(
        reexport_committed_bundle(&bad_cur_pre_pin, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed detached signature components disagree with TUF root key specification",
        })
    );

    // Predecessor-only signature (`root-v1-only`) on pre-pin v2 must still match v1's spec.
    let mut bad_prev_pre_pin = committed_consec.clone();
    let mut tampered_prev_sig = DetachedSignatureFile::from_mcj1_bytes(&pre_v2_prev_only_sig.1)?;
    tampered_prev_sig.components[0].key_id = "forged-prev-comp".to_owned();
    bad_prev_pre_pin
        .signatures
        .insert(pre_v2_prev_only_sig.0, tampered_prev_sig.to_mcj1_bytes()?);
    assert_eq!(
        reexport_committed_bundle(&bad_prev_pre_pin, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed detached signature components disagree with TUF root key specification",
        })
    );

    // Case 3: Verified rotation ABOVE the pin (`ver == 4 > pinned_ver == 3`) MUST preserve
    // dual-authority matching when a logical key_id is authorized by both v3 and v4 with
    // conflicting component identities.
    let mut dual_mismatch = committed_consec.clone();
    let mut v4_conflicting_root = rot_v4.root.clone();
    let (v4_conflict_spec, v4_conflict_sk) =
        make_custom_keypair("conflict-v4-comp", "conflict-v4-seed");
    v4_conflicting_root
        .keys
        .insert("root-shared".to_owned(), v4_conflict_spec);
    if let Some(root_role) = v4_conflicting_root.roles.get_mut(&BundleRole::Root) {
        root_role.key_ids.push("root-shared".to_owned());
    }
    let v4_conflict_bytes = v4_conflicting_root.to_mcj1_bytes()?;
    dual_mismatch
        .trust_roots
        .insert(4, v4_conflict_bytes.clone());

    let mut mf = BundleManifest::from_mcj1_bytes(&dual_mismatch.manifest_bytes)?;
    for entry in &mut mf.entries {
        if entry.path == "trust/root/4.json" {
            entry.size = v4_conflict_bytes.len() as u64;
            entry.sha256 = try_sha256(&v4_conflict_bytes)?;
            entry.sha512 = try_sha512(&v4_conflict_bytes)?;
        }
    }
    dual_mismatch.manifest_bytes = mf.to_mcj1_bytes()?;
    dual_mismatch.manifest_sha512 = try_sha512(&dual_mismatch.manifest_bytes)?;
    let mut tg = TufTargetsMetadata::from_mcj1_bytes(&dual_mismatch.targets_bytes)?;
    tg.targets.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: dual_mismatch.manifest_bytes.len() as u64,
            sha256: try_sha256(&dual_mismatch.manifest_bytes)?,
            sha512: dual_mismatch.manifest_sha512,
        },
    );
    dual_mismatch.targets_bytes = tg.to_mcj1_bytes()?;
    let mut sn = TufSnapshotMetadata::from_mcj1_bytes(&dual_mismatch.snapshot_bytes)?;
    sn.targets_size = dual_mismatch.targets_bytes.len() as u64;
    sn.targets_sha256 = try_sha256(&dual_mismatch.targets_bytes)?;
    sn.targets_sha512 = try_sha512(&dual_mismatch.targets_bytes)?;
    sn.manifest_size = dual_mismatch.manifest_bytes.len() as u64;
    sn.manifest_sha256 = try_sha256(&dual_mismatch.manifest_bytes)?;
    sn.manifest_sha512 = dual_mismatch.manifest_sha512;
    dual_mismatch.snapshot_bytes = sn.to_mcj1_bytes()?;
    let mut ts = TufTimestampMetadata::from_mcj1_bytes(&dual_mismatch.timestamp_bytes)?;
    ts.snapshot_size = dual_mismatch.snapshot_bytes.len() as u64;
    ts.snapshot_sha256 = try_sha256(&dual_mismatch.snapshot_bytes)?;
    ts.snapshot_sha512 = try_sha512(&dual_mismatch.snapshot_bytes)?;
    dual_mismatch.timestamp_bytes = ts.to_mcj1_bytes()?;

    // Sign trust/root/4.json under `root-shared` using v4's conflicting component identity:
    // matches `cur_spec` (v4) but conflicts with `prev_spec` (pinned v3).
    let (v4_conflict_sig_path, v4_conflict_sig_bytes) = sign_detached_file(
        BundleRole::Root,
        "root-shared",
        "trust/root/4.json",
        &v4_conflict_bytes,
        suite,
        &v4_conflict_sk,
        &crypto,
    )?;
    dual_mismatch
        .signatures
        .insert(v4_conflict_sig_path, v4_conflict_sig_bytes);
    for (sig_path, sig_bytes) in &mut dual_mismatch.signatures {
        let mut sig = DetachedSignatureFile::from_mcj1_bytes(sig_bytes)?;
        let subject: &[u8] = match sig.target_path.as_str() {
            "manifest.json" => &dual_mismatch.manifest_bytes,
            "trust/timestamp.json" => &dual_mismatch.timestamp_bytes,
            "trust/snapshot.json" => &dual_mismatch.snapshot_bytes,
            "trust/targets.json" => &dual_mismatch.targets_bytes,
            "trust/root/1.json" => &dual_mismatch.unverified_pre_pin_roots[&1],
            "trust/root/2.json" => &dual_mismatch.unverified_pre_pin_roots[&2],
            "trust/root/3.json" => &dual_mismatch.trust_roots[&3],
            "trust/root/4.json" => &v4_conflict_bytes,
            other => return Err(format!("unexpected sig target {other} ({sig_path})").into()),
        };
        sig.subject_sha256 = try_sha256(subject)?;
        sig.subject_sha512 = try_sha512(subject)?;
        *sig_bytes = sig.to_mcj1_bytes()?;
    }
    assert_eq!(
        reexport_committed_bundle(&dual_mismatch, BundleLimits::DEFAULT),
        Err(BundleError::TrustChainInvalid {
            detail: "committed detached signature components disagree with TUF root key specification",
        })
    );

    Ok(())
}
