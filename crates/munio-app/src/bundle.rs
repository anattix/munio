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
use munio_kernel::protection::PayloadFeatures;

use crate::error::AppError;
use crate::protection::OriginClassification;

/// Authenticated public-header domain prefix bound into every non-protected `mne2` envelope sealed
/// by [`seal_unprotected_recipient_envelope`] and required by
/// [`open_unprotected_recipient_envelope`].
///
/// `munio_custody::mne::seal_envelope` commits `public_header` into both the envelope transcript
/// digest and every chunk's AEAD AAD, preventing protected or untagged `mne2` envelopes from being
/// accepted as non-protected application envelopes at decryption time.
pub const UNPROTECTED_ENVELOPE_HEADER_PREFIX: &[u8] =
    munio_contracts::digest::DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG.as_bytes();

/// Result of read-only offline `MNB-1` bundle verification via [`verify_mnb1_bundle`].
///
/// Distinguishes read-only verification (`STORAGE_MUTATED == false`) at the type level from
/// sink-backed durable import ([`ImportedBundleReport`]). Its inner [`VerifiedImportPlanInput`] is
/// private so external callers cannot forge or mutate a verification report:
///
/// ```compile_fail
/// use munio_app::bundle::VerifiedBundleReport;
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn forge(verified_input: VerifiedImportPlanInput) -> VerifiedBundleReport {
///     VerifiedBundleReport { verified_input }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundleReport {
    verified_input: VerifiedImportPlanInput,
}

impl VerifiedBundleReport {
    /// Type-level proof that [`verify_mnb1_bundle`] performed zero durable storage mutations.
    pub const STORAGE_MUTATED: bool = false;

    /// Returns the verified non-executing import plan input produced by `munio-bundle`.
    #[must_use]
    pub const fn verified_input(&self) -> &VerifiedImportPlanInput {
        &self.verified_input
    }

    /// Consumes this report and returns the verified non-executing import plan input.
    #[must_use]
    pub fn into_verified_input(self) -> VerifiedImportPlanInput {
        self.verified_input
    }
}

/// Result of sink-backed `MNB-1` bundle verification and commit via [`import_mnb1_bundle`].
///
/// Durability of the committed bundle depends strictly on the caller-supplied
/// [`BundleImportSink`] implementation's `stage_bundle`, `fsync_staged`, and `commit_staged`
/// guarantees. Its inner [`VerifiedImportPlanInput`] is private so external callers cannot forge
/// an imported report without completing [`import_mnb1_bundle`]:
///
/// ```compile_fail
/// use munio_app::bundle::ImportedBundleReport;
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn forge(verified_input: VerifiedImportPlanInput) -> ImportedBundleReport {
///     ImportedBundleReport { verified_input }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedBundleReport {
    verified_input: VerifiedImportPlanInput,
}

impl ImportedBundleReport {
    /// Returns the verified non-executing import plan input committed through the supplied
    /// [`BundleImportSink`].
    #[must_use]
    pub const fn verified_input(&self) -> &VerifiedImportPlanInput {
        &self.verified_input
    }

    /// Consumes this report and returns the verified non-executing import plan input.
    #[must_use]
    pub fn into_verified_input(self) -> VerifiedImportPlanInput {
        self.verified_input
    }
}

/// Decrypted non-protected `mne2` recipient envelope authenticated and opened by
/// [`open_unprotected_recipient_envelope`].
#[derive(Debug)]
pub struct OpenedUnprotectedEnvelope {
    /// Authenticated payload class bound into the envelope header (`PayloadClass::Unprotected`).
    pub payload_class: PayloadClass,
    /// Caller public header bytes with [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] stripped after
    /// authenticated decryption.
    pub public_header: Vec<u8>,
    /// Decrypted plaintext bytes.
    pub plaintext: SecretVec,
}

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

/// Export a deterministic `MNB-1` bundle after deriving payload protection classification from
/// trusted origin [`PayloadFeatures`] and verifying agreement with `request.payload_class`.
///
/// Any derived protected [`PayloadClass`] (including [`PayloadClass::BundleAtRest`]) fails closed
/// with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) before `munio-bundle` is invoked. Any
/// disagreement between `request.payload_class` and the derived origin class fails closed with
/// [`AppError::PolicyRefused`] (`payload_class_mismatch`).
///
/// # Origin Trust Boundary
///
/// `features` must be populated by the trusted application origin boundary that produced the
/// bundle objects (never deserialized from untrusted peer input). Caller-supplied features alone
/// do not independently inspect arbitrary object bytes.
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] when `features` classify as any protected
/// class, [`AppError::PolicyRefused`] (`payload_class_mismatch`) when `request.payload_class`
/// disagrees with the derived class, or mapped [`AppError`] variants from
/// [`munio_bundle::export_bundle`].
pub fn export_mnb1_bundle(
    features: &PayloadFeatures,
    request: &ExportRequest<'_>,
) -> Result<ExportedBundle, AppError> {
    let classification = OriginClassification::from_features(features);
    if classification.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "MNB-1 export for protected payload class `{}` is blocked pending HQC-3 qualification",
            classification.payload_class.as_str()
        )));
    }
    if request.payload_class != classification.payload_class {
        return Err(AppError::policy_refused(
            "payload_class_mismatch",
            format!(
                "declared payload class `{}` disagrees with derived origin class `{}`",
                request.payload_class.as_str(),
                classification.payload_class.as_str()
            ),
        ));
    }
    export_bundle(request).map_err(AppError::from_bundle_error)
}

/// Verify an `MNB-1` bundle offline against `policy` with zero storage mutation.
///
/// Returns [`VerifiedBundleReport`] (`VerifiedBundleReport::STORAGE_MUTATED == false`) so callers
/// cannot confuse read-only verification with a durable import commit.
///
/// # Errors
///
/// Returns [`AppError`] on archive, TUF trust chain, signature, digest, tenant, or evidence
/// verification failure.
pub fn verify_mnb1_bundle(
    archive_bytes: &[u8],
    policy: &ImportPolicy<'_>,
) -> Result<VerifiedBundleReport, AppError> {
    let mut sink = NoopVerifySink;
    let imported = import_mnb1_bundle(archive_bytes, policy, &mut sink)?;
    Ok(VerifiedBundleReport {
        verified_input: imported.verified_input,
    })
}

/// Verify an `MNB-1` bundle against `policy` and atomically stage, fsync, and commit into `sink`
/// only after every verification check succeeds.
///
/// Non-execution ([`VerifiedImportPlanInput::AUTO_APPLY_PERMITTED`] `== false`) and zero imported
/// approvals ([`VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT`] `== 0`) are enforced by
/// construction by [`VerifiedImportPlanInput`] and guaranteed before any sink mutation occurs
/// inside [`verify_and_import_bundle`]. Actual on-disk durability depends strictly on the
/// caller-supplied [`BundleImportSink`] implementation.
///
/// # Errors
///
/// Returns [`AppError`] on any verification or sink failure.
pub fn import_mnb1_bundle<S: BundleImportSink>(
    archive_bytes: &[u8],
    policy: &ImportPolicy<'_>,
    sink: &mut S,
) -> Result<ImportedBundleReport, AppError> {
    let verified_input = verify_and_import_bundle(archive_bytes, policy, sink)
        .map_err(AppError::from_bundle_error)?;
    Ok(ImportedBundleReport { verified_input })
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

/// Seal a non-protected payload under `mne2-x25519-mlkem768-01` to named recipient keys after
/// deriving its [`PayloadClass`] from origin [`PayloadFeatures`].
///
/// Derives classification through [`OriginClassification::from_features`] and refuses every
/// protected class with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) so `mne2` can never be used as
/// a downgrade or bypass path for protected classes. Prepends
/// [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] to `public_header` before calling `seal_envelope`,
/// cryptographically binding the `Unprotected` payload class into the envelope transcript digest
/// and every chunk's AEAD AAD.
///
/// # Origin Trust Boundary
///
/// `features` must be populated by the trusted application origin boundary that produced
/// `plaintext` (never deserialized from untrusted peer input).
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] when `features` classify as any protected
/// class, or [`AppError::PolicyRefused`] if envelope sealing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit non-protected envelope boundary prevents ambient key or class defaults"
)]
pub fn seal_unprotected_recipient_envelope(
    features: &PayloadFeatures,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    recipient_keys: &[RecipientPublicComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<EncryptedEnvelope, AppError> {
    let classification = OriginClassification::from_features(features);
    if classification.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "protected payload class `{}` cannot use mne2 and requires mne3 custody",
            classification.payload_class.as_str()
        )));
    }
    let mut bound_header =
        Vec::with_capacity(UNPROTECTED_ENVELOPE_HEADER_PREFIX.len() + public_header.len());
    bound_header.extend_from_slice(UNPROTECTED_ENVELOPE_HEADER_PREFIX);
    bound_header.extend_from_slice(public_header);
    seal_envelope(
        EnvelopeSuite::Mne2X25519MlKem768,
        sender_id,
        receiver_id,
        &bound_header,
        recipient_keys,
        kem_providers,
        aead,
        plaintext,
        chunk_size,
    )
    .map_err(|err| AppError::policy_refused("envelope_seal_failed", err.to_string()))
}

/// Authenticate and open a non-protected `mne2-x25519-mlkem768-01` recipient envelope.
///
/// Does not accept a caller-asserted [`PayloadClass`]: first requires and strips
/// [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] from `envelope.public_header` before invoking any
/// cryptographic decryption provider (avoiding plaintext materialization for wrong-class headers),
/// then verifies the envelope's full cryptographic transcript, direction binding, and AEAD tags
/// (which bind the complete `envelope.public_header` including its class prefix) via
/// [`open_envelope`]. Envelopes lacking that exact authenticated class binding fail closed with
/// [`AppError::PolicyRefused`] (`envelope_class_header_invalid`).
///
/// # Errors
///
/// Returns [`AppError::PolicyRefused`] if the non-protected class header prefix is absent or if
/// envelope authentication or decryption fails.
pub fn open_unprotected_recipient_envelope(
    envelope: &EncryptedEnvelope,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    recipient_public_keys: &[RecipientPublicComponent],
    recipient_secret_keys: &[RecipientSecretComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
) -> Result<OpenedUnprotectedEnvelope, AppError> {
    let Some(public_header) = envelope
        .public_header
        .strip_prefix(UNPROTECTED_ENVELOPE_HEADER_PREFIX)
    else {
        return Err(AppError::policy_refused(
            "envelope_class_header_invalid",
            "envelope public_header is missing the unprotected class binding prefix",
        ));
    };

    let plaintext = open_envelope(
        envelope,
        EnvelopeSuite::Mne2X25519MlKem768,
        expected_sender_id,
        expected_receiver_id,
        recipient_public_keys,
        recipient_secret_keys,
        kem_providers,
        aead,
    )
    .map_err(|err| AppError::policy_refused("envelope_open_failed", err.to_string()))?;

    Ok(OpenedUnprotectedEnvelope {
        payload_class: PayloadClass::Unprotected,
        public_header: public_header.to_vec(),
        plaintext,
    })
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

        let exported = export_mnb1_bundle(&PayloadFeatures::default(), &req)?;

        // Every protected origin indicator must fail closed with exit code 8 even when the caller
        // declares `PayloadClass::Unprotected`.
        for features in [
            PayloadFeatures {
                has_escrow_secret: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_sealed_resource_value: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_backup: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_plan_sealed_refs: true,
                ..PayloadFeatures::default()
            },
        ] {
            let Err(prot_err) = export_mnb1_bundle(&features, &req) else {
                return Err(
                    "expected protected origin indicator export to fail closed despite unprotected declaration".into(),
                );
            };
            assert_eq!(
                prot_err.exit_code(),
                MunioExitCode::CryptoProfileUnavailable
            );
            assert_eq!(prot_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        }

        // Disagreement between a declared protected class and unprotected origin features must
        // fail closed with `payload_class_mismatch`, while matching protected features still fail
        // closed with the HQC-3 stop-gate.
        let mut protected_req = req;
        protected_req.payload_class = PayloadClass::BundleAtRest;
        let Err(mismatch_err) = export_mnb1_bundle(&PayloadFeatures::default(), &protected_req)
        else {
            return Err("expected declared/derived payload class mismatch to fail closed".into());
        };
        assert_eq!(mismatch_err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(mismatch_err.code(), "payload_class_mismatch");

        let Err(aligned_prot_err) = export_mnb1_bundle(
            &PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            },
            &protected_req,
        ) else {
            return Err("expected aligned protected class export to fail closed".into());
        };
        assert_eq!(
            aligned_prot_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(
            aligned_prot_err.limitation(),
            Some("LIM-PROTECTED-CLASS-HQC")
        );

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

        let verified_only = verify_mnb1_bundle(&exported.archive_bytes, &policy)?;
        const { assert!(!VerifiedBundleReport::STORAGE_MUTATED) };
        const { assert!(!VerifiedImportPlanInput::AUTO_APPLY_PERMITTED) };
        const { assert!(VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT == 0) };
        assert_eq!(
            verified_only.verified_input().manifest().bundle_id,
            "bundle-app-01"
        );

        let mut noop = NoopVerifySink;
        noop.abort_staged(VerifiedToken);

        let mut sink = MemBundleSink { committed: None };
        let imported = import_mnb1_bundle(&exported.archive_bytes, &policy, &mut sink)?;
        assert_eq!(
            imported.verified_input().manifest().bundle_id,
            "bundle-app-01"
        );
        assert_eq!(
            imported.verified_input().manifest_sha512(),
            verified_only.verified_input().manifest_sha512()
        );
        assert_eq!(
            imported.into_verified_input().manifest_sha512(),
            verified_only.into_verified_input().manifest_sha512()
        );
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
            &PayloadFeatures::default(),
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
            b"non-protected-envelope-body",
            1024,
        )?;
        assert!(
            env.public_header
                .starts_with(UNPROTECTED_ENVELOPE_HEADER_PREFIX)
        );
        let opened = open_unprotected_recipient_envelope(
            &env,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &aead,
        )?;
        assert_eq!(opened.payload_class, PayloadClass::Unprotected);
        assert_eq!(opened.public_header, b"hdr");
        assert_eq!(opened.plaintext.as_slice(), b"non-protected-envelope-body");

        // Any protected origin feature must fail closed with exit code 8 on seal.
        let protected_cases = [
            PayloadFeatures {
                has_escrow_secret: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_backup: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_sealed_resource_value: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_plan_sealed_refs: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            },
        ];
        for features in &protected_cases {
            let Err(seal_err) = seal_unprotected_recipient_envelope(
                features,
                "sender-1",
                "receiver-1",
                b"hdr",
                &pub_keys,
                &kems,
                &aead,
                b"protected",
                1024,
            ) else {
                return Err("expected protected seal refusal".into());
            };
            assert_eq!(
                seal_err.exit_code(),
                MunioExitCode::CryptoProfileUnavailable
            );
            assert_eq!(seal_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        }

        // An untagged mne2 envelope (sealed without UNPROTECTED_ENVELOPE_HEADER_PREFIX) must fail
        // closed BEFORE any KEM or AEAD decryption provider is invoked.
        struct CountingAead<'a> {
            inner: &'a dyn AeadCipher,
            open_calls: std::sync::atomic::AtomicUsize,
        }
        impl AeadCipher for CountingAead<'_> {
            fn suite_id(&self) -> &str {
                self.inner.suite_id()
            }
            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), CustodyEnvelopeError> {
                self.inner.seal(key, nonce, aad, plaintext)
            }
            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                let _ = self
                    .open_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.inner.open(key, nonce, aad, ciphertext, tag)
            }
        }
        let counting_aead = CountingAead {
            inner: &aead,
            open_calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let untagged_env = seal_envelope(
            EnvelopeSuite::Mne2X25519MlKem768,
            "sender-1",
            "receiver-1",
            b"hdr-without-class-prefix",
            &pub_keys,
            &kems,
            &aead,
            b"untagged-body",
            1024,
        )?;
        let Err(untagged_err) = open_unprotected_recipient_envelope(
            &untagged_env,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &counting_aead,
        ) else {
            return Err("expected untagged mne2 envelope to fail closed".into());
        };
        assert_eq!(untagged_err.code(), "envelope_class_header_invalid");
        assert_eq!(untagged_err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(
            counting_aead
                .open_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "wrong-class envelope must be rejected before calling AEAD decryption"
        );

        // Tampering with the prefix byte rejects pre-decryption; tampering with bytes after the
        // prefix (or forging the prefix onto an untagged envelope) fails AEAD authentication.
        let mut tampered_prefix = env.clone();
        tampered_prefix.public_header[0] ^= 0x01;
        let Err(tampered_prefix_err) = open_unprotected_recipient_envelope(
            &tampered_prefix,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &counting_aead,
        ) else {
            return Err("expected tampered prefix to fail closed before decryption".into());
        };
        assert_eq!(tampered_prefix_err.code(), "envelope_class_header_invalid");
        assert_eq!(
            counting_aead
                .open_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        let mut tampered_body_hdr = env.clone();
        tampered_body_hdr.public_header[UNPROTECTED_ENVELOPE_HEADER_PREFIX.len()] ^= 0x01;
        let Err(tampered_err) = open_unprotected_recipient_envelope(
            &tampered_body_hdr,
            "sender-1",
            "receiver-1",
            &pub_keys,
            &sec_keys,
            &kems,
            &aead,
        ) else {
            return Err("expected tampered public_header to fail authentication".into());
        };
        assert_eq!(tampered_err.code(), "envelope_open_failed");
        assert_eq!(tampered_err.exit_code(), MunioExitCode::PolicyRefused);

        // Mismatched receiver fails closed on open.
        let Err(mismatch) = open_unprotected_recipient_envelope(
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
            &PayloadFeatures::default(),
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
