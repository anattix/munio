//! Mode-neutral `MNB-1` bundle export, verification, verify-before-commit import, lossless
//! re-export, and non-protected `mne2` recipient envelope operations.

use munio_bundle::{
    BundleImportSink, BundleLimits, CommittedBundleRecord, ExportRequest, ExportedBundle,
    ImportPolicy, RoundTripReport, StagedBundlePayload, VerifiedImportPlanInput,
    compare_round_trip, export_bundle, reexport_committed_bundle, verify_and_import_bundle,
};
use munio_contracts::protection::PayloadClass;
use munio_crypto::registry::EnvelopeSuite;
use munio_custody::mne::{
    AeadCipher, EncryptedEnvelope, KemComponent, RecipientPublicComponent,
    RecipientSecretComponent, open_envelope, seal_envelope,
};
use munio_custody::secret::SecretVec;

use crate::error::AppError;

struct VerifiedToken;

/// Zero-mutation read-only sink used by [`verify_mnb1_bundle`] so verification executes the full
/// fail-closed TUF, signature, digest, tenant, and evidence pipeline without touching durable
/// storage.
struct NoopVerifySink;

impl BundleImportSink for NoopVerifySink {
    type StagedToken = VerifiedToken;

    fn stage_bundle(
        &mut self,
        _payload: &StagedBundlePayload<'_>,
    ) -> Result<Self::StagedToken, &'static str> {
        Ok(VerifiedToken)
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

/// Export a deterministic `MNB-1` bundle after enforcing protected-class stop-gate policy.
///
/// Any protected [`PayloadClass`] (including [`PayloadClass::BundleAtRest`]) fails closed with
/// `LIM-PROTECTED-CLASS-HQC` (exit code `8`).
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] for protected payload classes or mapped
/// [`AppError`] variants from [`munio_bundle::export_bundle`].
pub fn export_mnb1_bundle(request: &ExportRequest<'_>) -> Result<ExportedBundle, AppError> {
    if request.payload_class.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "MNB-1 export for protected payload class `{}` is blocked pending HQC-3 qualification",
            request.payload_class.as_str()
        )));
    }
    export_bundle(request).map_err(AppError::from_bundle_error)
}

/// Verify an `MNB-1` bundle offline against `policy` with zero storage mutation.
///
/// # Errors
///
/// Returns [`AppError`] on archive, TUF trust chain, signature, digest, tenant, or evidence
/// verification failure.
pub fn verify_mnb1_bundle(
    archive_bytes: &[u8],
    policy: &ImportPolicy<'_>,
) -> Result<VerifiedImportPlanInput, AppError> {
    let mut sink = NoopVerifySink;
    import_mnb1_bundle(archive_bytes, policy, &mut sink)
}

fn ensure_import_invariants(verified: &VerifiedImportPlanInput) -> Result<(), AppError> {
    if verified.auto_apply_permitted || verified.imported_approvals_count != 0 {
        return Err(AppError::policy_refused(
            "bundle_import_invariant_violation",
            "bundle import must never permit auto-apply or import approvals",
        ));
    }
    Ok(())
}

/// Verify an `MNB-1` bundle against `policy` and atomically stage, fsync, and commit into `sink`
/// only after every verification check succeeds.
///
/// Enforces the structural invariants that bundle import never auto-applies desired state
/// (`auto_apply_permitted == false`) and never imports approvals (`imported_approvals_count == 0`).
///
/// # Errors
///
/// Returns [`AppError`] on any verification, structural-invariant, or sink failure.
pub fn import_mnb1_bundle<S: BundleImportSink>(
    archive_bytes: &[u8],
    policy: &ImportPolicy<'_>,
    sink: &mut S,
) -> Result<VerifiedImportPlanInput, AppError> {
    let verified = verify_and_import_bundle(archive_bytes, policy, sink)
        .map_err(AppError::from_bundle_error)?;
    ensure_import_invariants(&verified)?;
    Ok(verified)
}

/// Deterministically re-export a previously committed `MNB-1` bundle without signing keys.
///
/// # Errors
///
/// Returns [`AppError`] if the committed record violates `MNB-1` archive bounds or formatting.
pub fn reexport_mnb1_bundle(
    record: &CommittedBundleRecord,
    limits: BundleLimits,
) -> Result<ExportedBundle, AppError> {
    reexport_committed_bundle(record, limits).map_err(AppError::from_bundle_error)
}

/// Verify bit-for-bit lossless `MNB-1` round-trip equivalence between `original` and `reexported`.
///
/// # Errors
///
/// Returns [`AppError`] if either archive is malformed or if any canonical entry diverges.
pub fn verify_mnb1_round_trip(
    original: &[u8],
    reexported: &[u8],
    limits: BundleLimits,
) -> Result<RoundTripReport, AppError> {
    compare_round_trip(original, reexported, &limits).map_err(AppError::from_bundle_error)
}

/// Seal a non-protected payload under `mne2-x25519-mlkem768-01` to named recipient keys.
///
/// Refuses every protected [`PayloadClass`] with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) so
/// `mne2` can never be used as a downgrade or bypass path for protected classes.
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] when `payload_class` is protected, or
/// [`AppError::PolicyRefused`] if envelope sealing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit non-protected envelope boundary prevents ambient key or class defaults"
)]
pub fn seal_unprotected_recipient_envelope(
    payload_class: PayloadClass,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    recipient_keys: &[RecipientPublicComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<EncryptedEnvelope, AppError> {
    if payload_class.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "protected payload class `{}` cannot use mne2 and requires mne3 custody",
            payload_class.as_str()
        )));
    }
    seal_envelope(
        EnvelopeSuite::Mne2X25519MlKem768,
        sender_id,
        receiver_id,
        public_header,
        recipient_keys,
        kem_providers,
        aead,
        plaintext,
        chunk_size,
    )
    .map_err(|err| AppError::policy_refused("envelope_seal_failed", err.to_string()))
}

/// Open a non-protected `mne2-x25519-mlkem768-01` recipient envelope.
///
/// Refuses every protected [`PayloadClass`] with `LIM-PROTECTED-CLASS-HQC` (exit code `8`).
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] when `payload_class` is protected, or
/// [`AppError::PolicyRefused`] if envelope authentication or decryption fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit non-protected envelope boundary prevents ambient key or class defaults"
)]
pub fn open_unprotected_recipient_envelope(
    payload_class: PayloadClass,
    envelope: &EncryptedEnvelope,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    recipient_public_keys: &[RecipientPublicComponent],
    recipient_secret_keys: &[RecipientSecretComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
) -> Result<SecretVec, AppError> {
    if payload_class.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "protected payload class `{}` cannot open via mne2 helper",
            payload_class.as_str()
        )));
    }
    open_envelope(
        envelope,
        EnvelopeSuite::Mne2X25519MlKem768,
        expected_sender_id,
        expected_receiver_id,
        recipient_public_keys,
        recipient_secret_keys,
        kem_providers,
        aead,
    )
    .map_err(|err| AppError::policy_refused("envelope_open_failed", err.to_string()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use munio_bundle::{
        ArtifactClass, BundleRole, EntryContentKind, ExportObject, MNB1_SCHEMA_VERSION,
        ObjectDigestAlgorithm, PinnedTrustRoot, RoleSigningKey, TufKeySpec, TufRoleSpec,
        TufRootMetadata,
    };
    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::ids::{MunioExitCode, TenantId};
    use munio_crypto::digest::{try_sha512, try_sha512_parts};
    use munio_crypto::registry::{CryptoProfile, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::TrustedComponentKey;
    use munio_custody::mne::{
        AEAD_TAG_LEN, CustodyEnvelopeError, KemEncapsulationOutput, ML_KEM_768_CIPHERTEXT_LEN,
        ML_KEM_768_ENCAPSULATION_KEY_LEN, ML_KEM_768_SHARED_SECRET_LEN, X25519_CIPHERTEXT_LEN,
        X25519_PUBLIC_KEY_LEN, X25519_SHARED_SECRET_LEN,
    };
    use munio_custody::secret::SecretBytes;
    use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};

    use super::*;

    struct DeterministicTestSig;

    impl DeterministicTestSig {
        fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[
                b"munio-app-test-pk\0",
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
                b"munio-app-test-sig\0",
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

    struct MemBundleSink {
        committed: Option<CommittedBundleRecord>,
    }

    impl BundleImportSink for MemBundleSink {
        type StagedToken = CommittedBundleRecord;

        fn stage_bundle(
            &mut self,
            payload: &StagedBundlePayload<'_>,
        ) -> Result<Self::StagedToken, &'static str> {
            Ok(CommittedBundleRecord::from_staged_payload(payload))
        }

        fn fsync_staged(&mut self, _token: &Self::StagedToken) -> Result<(), &'static str> {
            Ok(())
        }

        fn commit_staged(
            &mut self,
            token: Self::StagedToken,
        ) -> Result<(), (&'static str, Self::StagedToken)> {
            self.committed = Some(token);
            Ok(())
        }

        fn abort_staged(&mut self, _token: Self::StagedToken) {}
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
            munio_custody::mne::AEAD_SUITE_AES_256_GCM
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

    fn build_role_keys(suite: SignatureSuite) -> (TufRootMetadata, Vec<RoleSigningKey>) {
        let mut keys = BTreeMap::new();
        let mut roles = BTreeMap::new();
        let mut signers = Vec::new();
        for role in BundleRole::ALL {
            let key_id = format!("key-{}", role.as_str());
            let mut trusted_components = Vec::new();
            let mut signing_components = Vec::new();
            for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                let comp_id = format!("{key_id}-c{idx}");
                let secret = format!("{}-{}-{}", role.as_str(), alg, idx).into_bytes();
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
            version: 1,
            artifact_class: ArtifactClass::PolicyBundle,
            expires_at_epoch_secs: 2_000_000_000,
            trust_floor_epoch: 1,
            revocation_epoch: 0,
            keys,
            roles,
            critical_extensions: Vec::new(),
        };
        (root, signers)
    }

    #[test]
    fn bundle_export_verify_import_and_lossless_reexport_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (root, signers) = build_role_keys(suite);
        let root_bytes = root.to_mcj1_bytes()?;
        let root_sha512: Sha512Digest = try_sha512(&root_bytes)?;

        let sig = DeterministicTestSig;
        let req = ExportRequest {
            bundle_id: "bundle-app-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: tenant_id.clone(),
            created_at_epoch_secs: 1_750_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: vec![root.clone()],
            timestamp_version: 1,
            timestamp_expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_expires_at_epoch_secs: 2_000_000_000,
            targets_version: 1,
            targets_expires_at_epoch_secs: 2_000_000_000,
            objects: vec![ExportObject {
                algorithm: ObjectDigestAlgorithm::Sha256,
                content_kind: EntryContentKind::Object,
                data: b"plan-payload-bytes".to_vec(),
                extra_fields: BTreeMap::new(),
            }],
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::default(),
            role_signers: &signers,
            signer: &sig,
            verifier: &sig,
        };

        let exported = export_mnb1_bundle(&req)?;

        // Protected payload class must fail closed with exit code 8.
        let mut protected_req = req;
        protected_req.payload_class = PayloadClass::BundleAtRest;
        let Err(prot_err) = export_mnb1_bundle(&protected_req) else {
            return Err("expected protected class export to fail closed".into());
        };
        assert_eq!(
            prot_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(prot_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let mut pinned_roots = BTreeMap::new();
        pinned_roots.insert(
            ArtifactClass::PolicyBundle,
            PinnedTrustRoot {
                root,
                root_sha512,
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
        let policy = ImportPolicy {
            destination_tenant_id: tenant_id,
            pinned_roots,
            limits: BundleLimits::default(),
            now_epoch_secs: 1_750_000_010,
            max_clock_skew_secs: 300,
            adoption: None,
            adoption_authority_keys: BTreeMap::new(),
            verifier: &sig,
            evidence_verifier: None,
            expected_governance_trust_root: None,
            verified_profile_selection: None,
            verified_profile_exceptions: &[],
            expected_crypto_profile: None,
            min_crypto_profile_epoch: 0,
        };

        let mut verified_only = verify_mnb1_bundle(&exported.archive_bytes, &policy)?;
        assert!(!verified_only.auto_apply_permitted);
        assert_eq!(verified_only.imported_approvals_count, 0);
        ensure_import_invariants(&verified_only)?;

        verified_only.auto_apply_permitted = true;
        let Err(auto_err) = ensure_import_invariants(&verified_only) else {
            return Err("expected auto_apply_permitted invariant violation".into());
        };
        assert_eq!(auto_err.code(), "bundle_import_invariant_violation");
        assert_eq!(auto_err.exit_code(), MunioExitCode::PolicyRefused);

        verified_only.auto_apply_permitted = false;
        verified_only.imported_approvals_count = 1;
        let Err(approvals_err) = ensure_import_invariants(&verified_only) else {
            return Err("expected imported_approvals_count invariant violation".into());
        };
        assert_eq!(approvals_err.code(), "bundle_import_invariant_violation");

        let mut noop = NoopVerifySink;
        noop.abort_staged(VerifiedToken);

        let mut sink = MemBundleSink { committed: None };
        let imported = import_mnb1_bundle(&exported.archive_bytes, &policy, &mut sink)?;
        assert_eq!(imported.manifest.bundle_id, "bundle-app-01");
        let committed = sink
            .committed
            .ok_or("expected sink to hold committed bundle record")?;

        let reexported = reexport_mnb1_bundle(&committed, BundleLimits::default())?;
        let rt = verify_mnb1_round_trip(
            &exported.archive_bytes,
            &reexported.archive_bytes,
            BundleLimits::default(),
        )?;
        assert!(rt.archive_bytes_identical);
        assert_eq!(rt.object_count, 1);

        // Tampered archive bytes fail round-trip verification cleanly.
        let mut tampered = reexported.archive_bytes.clone();
        tampered[0] ^= 0xFF;
        let Err(rt_err) =
            verify_mnb1_round_trip(&exported.archive_bytes, &tampered, BundleLimits::default())
        else {
            return Err("expected tampered archive round-trip error".into());
        };
        assert_eq!(rt_err.exit_code(), MunioExitCode::ValidationError);
        Ok(())
    }

    #[test]
    fn unprotected_mne2_recipient_envelope_round_trip_and_protected_refusal()
    -> Result<(), Box<dyn std::error::Error>> {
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

        let pub_keys = vec![
            RecipientPublicComponent {
                algorithm: "x25519".to_owned(),
                public_key: vec![0x11; X25519_PUBLIC_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: "ml-kem-768".to_owned(),
                public_key: vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
        ];
        let sec_keys = vec![
            RecipientSecretComponent {
                algorithm: "x25519".to_owned(),
                secret_key: SecretVec::new(vec![0x11; 32]),
            },
            RecipientSecretComponent {
                algorithm: "ml-kem-768".to_owned(),
                secret_key: SecretVec::new(vec![0x22; 64]),
            },
        ];

        let env = seal_unprotected_recipient_envelope(
            PayloadClass::Unprotected,
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
            b"non-protected-envelope-body",
            1024,
        )?;
        let opened = open_unprotected_recipient_envelope(
            PayloadClass::Unprotected,
            &env,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &aead,
        )?;
        assert_eq!(opened.as_slice(), b"non-protected-envelope-body");

        // Protected classes must fail closed with exit code 8 on both seal and open.
        let Err(seal_err) = seal_unprotected_recipient_envelope(
            PayloadClass::Backup,
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
            b"backup",
            1024,
        ) else {
            return Err("expected protected seal refusal".into());
        };
        assert_eq!(
            seal_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(seal_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let Err(open_err) = open_unprotected_recipient_envelope(
            PayloadClass::SealedResourceValue,
            &env,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &aead,
        ) else {
            return Err("expected protected open refusal".into());
        };
        assert_eq!(
            open_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(open_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        // Mismatched receiver fails closed on open.
        let Err(mismatch) = open_unprotected_recipient_envelope(
            PayloadClass::Unprotected,
            &env,
            "sender-1",
            "wrong-receiver",
            &pub_keys,
            &sec_keys,
            &kems,
            &aead,
        ) else {
            return Err("expected mismatched receiver refusal".into());
        };
        assert_eq!(mismatch.exit_code(), MunioExitCode::PolicyRefused);

        // Underlying seal_envelope validation failure (zero chunk size) maps to PolicyRefused.
        let Err(bad_chunk) = seal_unprotected_recipient_envelope(
            PayloadClass::Unprotected,
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
            b"body",
            0,
        ) else {
            return Err("expected zero-chunk-size seal failure".into());
        };
        assert_eq!(bad_chunk.code(), "envelope_seal_failed");
        assert_eq!(bad_chunk.exit_code(), MunioExitCode::PolicyRefused);
        Ok(())
    }
}
