//! Mode-neutral `MNB-1` bundle export, verification, verify-before-commit import, lossless
//! re-export, and non-protected `mne2` recipient envelope operations.

use std::collections::BTreeMap;

use munio_bundle::{
    ArtifactClass, BundleImportSink, BundleLimits, BundleManifest, CommittedBundleRecord,
    EntryContentKind, ExportObject, ExportRequest, ExportedBundle, ImportPolicy,
    ObjectDigestAlgorithm, RoleSigningKey, RoundTripReport, StagedBundlePayload, TenantProvenance,
    TufRootMetadata, VerifiedImportPlanInput, compare_round_trip, export_bundle,
    reexport_committed_bundle, verify_and_import_bundle,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::FloorCheckpoint;
use munio_crypto::registry::{CryptoProfile, EnvelopeSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_custody::mne::{
    AeadCipher, EncryptedEnvelope, KemComponent, RecipientPublicComponent,
    RecipientSecretComponent, open_envelope, seal_envelope,
};
use munio_custody::secret::SecretVec;
use munio_custody::sign::SignatureSigner;
use munio_kernel::protection::PayloadFeatures;

use crate::error::AppError;
use crate::protection::{AdmittedUnprotectedPayload, OriginClassification};

/// Sender-asserted, tamper-evident public-header domain prefix bound into every non-protected
/// `mne2` envelope sealed by [`seal_unprotected_recipient_envelope`] and required by
/// [`open_unprotected_recipient_envelope`].
///
/// `munio_custody::mne::seal_envelope` commits `public_header` into both the envelope transcript
/// digest and every chunk's AEAD AAD, preventing protected or untagged `mne2` envelopes from being
/// accepted as non-protected application envelopes at decryption time. Because a sender holding
/// the recipient's public keys could still forge this prefix over arbitrary plaintext, receivers
/// must decode and validate the decrypted bytes through typed admission before relying on policy
/// classification for downstream handling.
pub const UNPROTECTED_ENVELOPE_HEADER_PREFIX: &[u8] =
    munio_contracts::digest::DOMAIN_APP_UNPROTECTED_ENVELOPE_HEADER_TAG.as_bytes();

/// Intended persistence posture for an `MNB-1` bundle exported via [`export_mnb1_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BundleStoragePosture {
    /// Ephemeral transfer or verification payload (`PayloadClass::Unprotected` when the artifact
    /// class is also non-protected).
    EphemeralTransit,
    /// Offline bundle stored at rest (`PayloadClass::BundleAtRest`, stop-gated behind
    /// `LIM-PROTECTED-CLASS-HQC` until HQC-3 qualification).
    AtRest,
}

/// Payload-bound unprotected object admitted for `MNB-1` bundle export.
///
/// Its inner [`AdmittedUnprotectedPayload`] is private and always serialized verbatim as
/// [`EntryContentKind::Object`], preventing arbitrary unverified byte slices or protected sealed
/// envelopes from entering [`export_mnb1_bundle`]:
///
/// ```compile_fail
/// use munio_app::bundle::UnprotectedExportObject;
/// use munio_bundle::ObjectDigestAlgorithm;
///
/// let _forged = UnprotectedExportObject::new(ObjectDigestAlgorithm::Sha256, b"secret".to_vec());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnprotectedExportObject {
    algorithm: ObjectDigestAlgorithm,
    payload: AdmittedUnprotectedPayload,
}

impl UnprotectedExportObject {
    /// Wrap an already-admitted [`AdmittedUnprotectedPayload`] under `algorithm`.
    #[must_use]
    pub const fn new(
        algorithm: ObjectDigestAlgorithm,
        payload: AdmittedUnprotectedPayload,
    ) -> Self {
        Self { algorithm, payload }
    }

    /// Digest algorithm naming `objects/<algorithm>/<hex>`.
    #[must_use]
    pub const fn algorithm(&self) -> ObjectDigestAlgorithm {
        self.algorithm
    }

    /// Borrow the payload-bound unprotected bytes that will be exported verbatim.
    #[must_use]
    pub const fn payload(&self) -> &AdmittedUnprotectedPayload {
        &self.payload
    }
}

/// Payload-bound parameters for deterministic `MNB-1` bundle export through [`export_mnb1_bundle`].
///
/// Unlike raw [`ExportRequest`], callers cannot supply an arbitrary `payload_class`, raw
/// untyped object bytes, `EntryContentKind::SealedEnvelope`, or arbitrary manifest extension
/// fields. Protection classification is derived directly inside [`export_mnb1_bundle`] from
/// [`Self::storage_posture`], [`Self::artifact_class`], and the already-admitted
/// [`UnprotectedExportObject`] payloads.
pub struct UnprotectedExportRequest<'a> {
    /// Logical bundle identifier.
    pub bundle_id: String,
    /// Functional artifact class (`StateSnapshot` and `EvidenceExport` derive protected classes
    /// and fail closed with `LIM-PROTECTED-CLASS-HQC`).
    pub artifact_class: ArtifactClass,
    /// Persistence posture (`AtRest` derives `PayloadClass::BundleAtRest` and fails closed with
    /// `LIM-PROTECTED-CLASS-HQC`).
    pub storage_posture: BundleStoragePosture,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Creation timestamp (Unix epoch seconds, `>= 1`).
    pub created_at_epoch_secs: u64,
    /// Cryptographic profile governing signature suites.
    pub crypto_profile: CryptoProfile,
    /// Cryptographic profile epoch (`0` at genesis).
    pub crypto_profile_epoch: u64,
    /// Optional profile-selection reference.
    pub crypto_selection_ref: Option<Sha512Digest>,
    /// Contiguous chain of TUF root metadata (`[v, v+1, ..., v+k]`); the final entry is active.
    pub root_chain: Vec<TufRootMetadata>,
    /// Timestamp metadata version (`>= 1`).
    pub timestamp_version: u64,
    /// Timestamp metadata expiry (Unix epoch seconds).
    pub timestamp_expires_at_epoch_secs: u64,
    /// Snapshot metadata version (`>= 1`).
    pub snapshot_version: u64,
    /// Snapshot metadata expiry (Unix epoch seconds).
    pub snapshot_expires_at_epoch_secs: u64,
    /// Targets metadata version (`>= 1`).
    pub targets_version: u64,
    /// Targets metadata expiry (Unix epoch seconds).
    pub targets_expires_at_epoch_secs: u64,
    /// Payload-bound unprotected objects to embed under `objects/<algorithm>/<hex>`.
    pub objects: Vec<UnprotectedExportObject>,
    /// Archive and manifest bounds enforced during export.
    pub limits: BundleLimits,
    /// Role signing keys used to produce detached signatures.
    pub role_signers: &'a [RoleSigningKey],
    /// Pure-Rust custody signature signer.
    pub signer: &'a dyn SignatureSigner,
    /// Pure-Rust signature verifier used to self-verify every generated detached signature.
    pub verifier: &'a dyn SignatureVerifier,
}

/// Result of read-only offline `MNB-1` bundle verification via [`verify_mnb1_bundle`].
///
/// Distinguishes read-only verification (`STORAGE_MUTATED == false`) at the type level from
/// sink-backed durable import ([`ImportedBundleReport`]) and never exposes a raw
/// [`VerifiedImportPlanInput`] or [`CommittedImportPlanInput`], preserving verification-versus-
/// import provenance even across owned return values:
///
/// ```compile_fail
/// use munio_app::bundle::VerifiedBundleReport;
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn forge(verified_input: VerifiedImportPlanInput) -> VerifiedBundleReport {
///     VerifiedBundleReport { verified_input }
/// }
/// ```
///
/// A [`VerifiedBundleReport`] cannot be passed where an [`ImportedBundleReport`] is required:
///
/// ```compile_fail
/// use munio_app::bundle::{ImportedBundleReport, VerifiedBundleReport};
///
/// fn require_imported(_report: ImportedBundleReport) {}
/// fn misuse(verified: VerifiedBundleReport) {
///     require_imported(verified);
/// }
/// ```
///
/// A [`VerifiedBundleReport`] cannot yield a [`VerifiedImportPlanInput`] or
/// [`CommittedImportPlanInput`]:
///
/// ```compile_fail
/// use munio_app::bundle::VerifiedBundleReport;
///
/// fn erase_provenance(verified: VerifiedBundleReport) {
///     let _ = verified.into_verified_input();
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundleReport {
    verified_input: VerifiedImportPlanInput,
}

impl VerifiedBundleReport {
    /// Type-level proof that [`verify_mnb1_bundle`] performed zero durable storage mutations.
    pub const STORAGE_MUTATED: bool = false;

    /// Returns the verified bundle manifest.
    #[must_use]
    pub const fn manifest(&self) -> &BundleManifest {
        self.verified_input.manifest()
    }

    /// Returns the SHA-512 digest of `manifest.json`.
    #[must_use]
    pub const fn manifest_sha512(&self) -> &Sha512Digest {
        self.verified_input.manifest_sha512()
    }

    /// Returns the active TUF root after any verified `N -> N+1` rotations.
    #[must_use]
    pub const fn active_root(&self) -> &TufRootMetadata {
        self.verified_input.active_root()
    }

    /// Returns the SHA-512 digest of canonical verified active root bytes.
    #[must_use]
    pub const fn active_root_sha512(&self) -> &Sha512Digest {
        self.verified_input.active_root_sha512()
    }

    /// Returns the final verified local trust-floor checkpoint bound to `active_root`.
    #[must_use]
    pub const fn final_floor_checkpoint(&self) -> &FloorCheckpoint {
        self.verified_input.final_floor_checkpoint()
    }

    /// Returns the verified timestamp metadata version.
    #[must_use]
    pub const fn timestamp_version(&self) -> u64 {
        self.verified_input.timestamp_version()
    }

    /// Returns the SHA-512 digest of canonical verified `trust/timestamp.json` bytes.
    #[must_use]
    pub const fn timestamp_sha512(&self) -> &Sha512Digest {
        self.verified_input.timestamp_sha512()
    }

    /// Returns the verified snapshot metadata version.
    #[must_use]
    pub const fn snapshot_version(&self) -> u64 {
        self.verified_input.snapshot_version()
    }

    /// Returns the SHA-512 digest of canonical verified `trust/snapshot.json` bytes.
    #[must_use]
    pub const fn snapshot_sha512(&self) -> &Sha512Digest {
        self.verified_input.snapshot_sha512()
    }

    /// Returns the verified targets metadata version.
    #[must_use]
    pub const fn targets_version(&self) -> u64 {
        self.verified_input.targets_version()
    }

    /// Returns the SHA-512 digest of canonical verified `trust/targets.json` bytes.
    #[must_use]
    pub const fn targets_sha512(&self) -> &Sha512Digest {
        self.verified_input.targets_sha512()
    }

    /// Returns the verified tenant provenance.
    #[must_use]
    pub const fn provenance(&self) -> &TenantProvenance {
        self.verified_input.provenance()
    }

    /// Returns the verified content-addressed object SHA-512 digests keyed by canonical archive
    /// path.
    #[must_use]
    pub const fn verified_object_digests(&self) -> &BTreeMap<String, Sha512Digest> {
        self.verified_input.verified_object_digests()
    }

    /// Returns the number of embedded evidence records validated via `munio-evidence`.
    #[must_use]
    pub const fn verified_evidence_count(&self) -> usize {
        self.verified_input.verified_evidence_count()
    }
}

/// Owned provenance-preserving wrapper around a [`VerifiedImportPlanInput`] that completed a
/// sink-backed [`import_mnb1_bundle`] commit.
///
/// External callers cannot construct this wrapper directly or forge it from a
/// [`VerifiedBundleReport`]:
///
/// ```compile_fail
/// use munio_app::bundle::CommittedImportPlanInput;
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn forge(verified_input: VerifiedImportPlanInput) -> CommittedImportPlanInput {
///     CommittedImportPlanInput { verified_input }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedImportPlanInput {
    verified_input: VerifiedImportPlanInput,
}

impl CommittedImportPlanInput {
    /// Type-level marker proving this input originated from a sink-committed [`import_mnb1_bundle`]
    /// call rather than read-only [`verify_mnb1_bundle`].
    pub const STORAGE_MUTATED: bool = true;

    /// Borrow the underlying verified non-executing import plan input committed through a
    /// [`BundleImportSink`].
    #[must_use]
    pub const fn verified_input(&self) -> &VerifiedImportPlanInput {
        &self.verified_input
    }

    /// Consume this committed wrapper and return the underlying [`VerifiedImportPlanInput`] for
    /// downstream `munio-bundle` consumers.
    #[must_use]
    pub fn into_verified_input(self) -> VerifiedImportPlanInput {
        self.verified_input
    }
}

/// Result of sink-backed `MNB-1` bundle verification and commit via [`import_mnb1_bundle`].
///
/// Durability of the committed bundle depends strictly on the caller-supplied
/// [`BundleImportSink`] implementation's `stage_bundle`, `fsync_staged`, and `commit_staged`
/// guarantees. Its inner [`CommittedImportPlanInput`] is private so external callers cannot forge
/// an imported report without completing [`import_mnb1_bundle`]:
///
/// ```compile_fail
/// use munio_app::bundle::{CommittedImportPlanInput, ImportedBundleReport};
///
/// fn forge(committed_input: CommittedImportPlanInput) -> ImportedBundleReport {
///     ImportedBundleReport { committed_input }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedBundleReport {
    committed_input: CommittedImportPlanInput,
}

impl ImportedBundleReport {
    /// Type-level marker proving [`import_mnb1_bundle`] committed through the caller-supplied
    /// [`BundleImportSink`].
    pub const STORAGE_MUTATED: bool = true;

    /// Borrow the provenance-preserving [`CommittedImportPlanInput`] produced by
    /// [`import_mnb1_bundle`].
    #[must_use]
    pub const fn committed_input(&self) -> &CommittedImportPlanInput {
        &self.committed_input
    }

    /// Consume this report and return the provenance-preserving [`CommittedImportPlanInput`].
    #[must_use]
    pub fn into_committed_input(self) -> CommittedImportPlanInput {
        self.committed_input
    }
}

/// Decrypted non-protected `mne2` recipient envelope opened by
/// [`open_unprotected_recipient_envelope`].
///
/// Integrity of [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] and [`Self::public_header`] is
/// cryptographically bound into the envelope transcript and AEAD AAD, proving tamper-evident
/// delivery of the sender-asserted non-protected envelope class. Receivers must decode and
/// validate [`Self::plaintext`] through typed admission before relying on its contents or policy
/// classification.
#[derive(Debug)]
pub struct OpenedUnprotectedEnvelope {
    /// Caller public header bytes with [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] stripped after
    /// authenticated decryption.
    pub public_header: Vec<u8>,
    /// Decrypted plaintext bytes (must be decoded and validated via typed admission before
    /// downstream policy decisions).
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

const fn derive_export_payload_features(
    storage_posture: BundleStoragePosture,
    artifact_class: ArtifactClass,
) -> PayloadFeatures {
    let is_bundle_at_rest = match storage_posture {
        BundleStoragePosture::EphemeralTransit => false,
        BundleStoragePosture::AtRest => true,
    };
    let (is_backup, has_evidence_pii) = match artifact_class {
        ArtifactClass::PolicyBundle
        | ArtifactClass::PackageCatalog
        | ArtifactClass::CompliancePack
        | ArtifactClass::TrustUpdate => (false, false),
        ArtifactClass::StateSnapshot => (true, false),
        ArtifactClass::EvidenceExport => (false, true),
    };
    PayloadFeatures {
        has_escrow_secret: false,
        has_sealed_resource_value: false,
        is_bundle_at_rest,
        is_backup,
        has_evidence_pii,
        has_plan_sealed_refs: false,
    }
}

/// Export a deterministic `MNB-1` bundle after deriving payload protection classification strictly
/// from the typed [`UnprotectedExportRequest`] (`storage_posture`, `artifact_class`, and
/// payload-bound [`UnprotectedExportObject`] carriers).
///
/// Any derived protected [`PayloadClass`](munio_contracts::protection::PayloadClass) — including
/// [`BundleStoragePosture::AtRest`] (`BundleAtRest`), [`ArtifactClass::StateSnapshot`] (`Backup`),
/// and [`ArtifactClass::EvidenceExport`] (`EvidenceWithPii`) — fails closed with
/// `LIM-PROTECTED-CLASS-HQC` (exit code `8`) before `munio-bundle` is invoked. Every embedded
/// object is serialized directly from its [`AdmittedUnprotectedPayload`] as
/// [`EntryContentKind::Object`] with derived
/// `payload_class == PayloadClass::Unprotected`.
///
/// # Errors
///
/// Returns [`AppError::CryptoProfileUnavailable`] when `request` derives any protected payload
/// class, or mapped [`AppError`] variants from [`munio_bundle::export_bundle`].
pub fn export_mnb1_bundle(
    request: &UnprotectedExportRequest<'_>,
) -> Result<ExportedBundle, AppError> {
    let derived_features =
        derive_export_payload_features(request.storage_posture, request.artifact_class);
    let classification = OriginClassification::from_features(&derived_features);
    if classification.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "MNB-1 export for protected payload class `{}` is blocked pending HQC-3 qualification",
            classification.payload_class.as_str()
        )));
    }
    let objects: Vec<ExportObject> = request
        .objects
        .iter()
        .map(|obj| ExportObject {
            algorithm: obj.algorithm(),
            content_kind: EntryContentKind::Object,
            data: obj.payload().as_bytes().to_vec(),
            extra_fields: BTreeMap::new(),
        })
        .collect();
    let inner_request = ExportRequest {
        bundle_id: request.bundle_id.clone(),
        artifact_class: request.artifact_class,
        tenant_id: request.tenant_id.clone(),
        created_at_epoch_secs: request.created_at_epoch_secs,
        crypto_profile: request.crypto_profile,
        crypto_profile_epoch: request.crypto_profile_epoch,
        crypto_selection_ref: request.crypto_selection_ref,
        payload_class: classification.payload_class,
        root_chain: request.root_chain.clone(),
        timestamp_version: request.timestamp_version,
        timestamp_expires_at_epoch_secs: request.timestamp_expires_at_epoch_secs,
        snapshot_version: request.snapshot_version,
        snapshot_expires_at_epoch_secs: request.snapshot_expires_at_epoch_secs,
        targets_version: request.targets_version,
        targets_expires_at_epoch_secs: request.targets_expires_at_epoch_secs,
        objects,
        manifest_extra_fields: BTreeMap::new(),
        limits: request.limits,
        role_signers: request.role_signers,
        signer: request.signer,
        verifier: request.verifier,
    };
    export_bundle(&inner_request).map_err(AppError::from_bundle_error)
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
    let verified_input = verify_and_import_bundle(archive_bytes, policy, &mut sink)
        .map_err(AppError::from_bundle_error)?;
    Ok(VerifiedBundleReport { verified_input })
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
    Ok(ImportedBundleReport {
        committed_input: CommittedImportPlanInput { verified_input },
    })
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

/// Seal a payload-bound [`AdmittedUnprotectedPayload`] under `mne2-x25519-mlkem768-01` to named
/// recipient keys.
///
/// Accepts strictly [`AdmittedUnprotectedPayload`] (never arbitrary raw byte slices paired with
/// caller-supplied [`PayloadFeatures`]) so protected origin objects cannot bypass `mne3` custody
/// by forging unprotected flags. Prepends [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] to
/// `public_header` before calling `seal_envelope`, cryptographically binding the `Unprotected`
/// payload class into the envelope transcript digest and every chunk's AEAD AAD.
///
/// Raw byte slices and protected sealed carriers are rejected at compile time:
///
/// ```compile_fail
/// use munio_app::bundle::seal_unprotected_recipient_envelope;
/// use munio_custody::mne::{AeadCipher, KemComponent, RecipientPublicComponent};
///
/// fn misuse(
///     keys: &[RecipientPublicComponent],
///     kems: &[&dyn KemComponent],
///     aead: &dyn AeadCipher,
/// ) {
///     let _ = seal_unprotected_recipient_envelope(
///         b"raw-secret-bytes",
///         "sender-1",
///         "receiver-1",
///         b"hdr",
///         keys,
///         kems,
///         aead,
///         1024,
///     );
/// }
/// ```
///
/// # Errors
///
/// Returns [`AppError::PolicyRefused`] if envelope sealing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit non-protected envelope boundary prevents ambient key or class defaults"
)]
pub fn seal_unprotected_recipient_envelope(
    payload: &AdmittedUnprotectedPayload,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    recipient_keys: &[RecipientPublicComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
    chunk_size: usize,
) -> Result<EncryptedEnvelope, AppError> {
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
        payload.as_bytes(),
        chunk_size,
    )
    .map_err(|err| AppError::policy_refused("envelope_seal_failed", err.to_string()))
}

/// Authenticate and open a non-protected `mne2-x25519-mlkem768-01` recipient envelope.
///
/// Does not accept a caller-asserted [`PayloadClass`](munio_contracts::protection::PayloadClass):
/// first requires and strips [`UNPROTECTED_ENVELOPE_HEADER_PREFIX`] from `envelope.public_header`
/// before invoking any cryptographic decryption provider (avoiding plaintext materialization for
/// wrong-class headers), then verifies the envelope's full cryptographic transcript, direction
/// binding, and AEAD tags (which bind the complete `envelope.public_header` including its
/// sender-asserted class prefix) via [`open_envelope`]. Envelopes lacking that exact
/// tamper-evident class binding fail closed with [`AppError::PolicyRefused`]
/// (`envelope_class_header_invalid`).
///
/// Because public-key recipient envelopes do not authenticate sender honesty on their own,
/// callers must decode and validate the returned [`OpenedUnprotectedEnvelope::plaintext`] through
/// typed admission before relying on policy classification for downstream handling.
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
        public_header: public_header.to_vec(),
        plaintext,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use munio_bundle::{
        ArtifactClass, BundleRole, MNB1_SCHEMA_VERSION, ObjectDigestAlgorithm, PinnedTrustRoot,
        RoleSigningKey, TufKeySpec, TufRoleSpec, TufRootMetadata,
    };
    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::ids::{MunioExitCode, TenantId};
    use munio_contracts::protection::{Clear, PayloadClass};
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

    use crate::protection::OriginPayload;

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
        let clear_plan_raw = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-bundle-01","actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1}]}"#
        );
        let plan_payload = AdmittedUnprotectedPayload::from_clear_plan(clear_plan_raw.as_bytes())?;
        let obj = UnprotectedExportObject::new(ObjectDigestAlgorithm::Sha256, plan_payload.clone());
        assert_eq!(obj.algorithm(), ObjectDigestAlgorithm::Sha256);
        assert_eq!(obj.payload(), &plan_payload);

        let req = UnprotectedExportRequest {
            bundle_id: "bundle-app-01".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            storage_posture: BundleStoragePosture::EphemeralTransit,
            tenant_id: tenant_id.clone(),
            created_at_epoch_secs: 1_750_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            root_chain: vec![root.clone()],
            timestamp_version: 7,
            timestamp_expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 5,
            snapshot_expires_at_epoch_secs: 2_000_000_000,
            targets_version: 3,
            targets_expires_at_epoch_secs: 2_000_000_000,
            objects: vec![obj],
            limits: BundleLimits::default(),
            role_signers: &signers,
            signer: &sig,
            verifier: &sig,
        };

        let exported = export_mnb1_bundle(&req)?;

        // At-rest bundle posture, state-snapshot (backup), and evidence-export artifact classes
        // derive protected classes directly from the typed request and fail closed with exit code 8.
        let mut at_rest_req = UnprotectedExportRequest {
            bundle_id: req.bundle_id.clone(),
            artifact_class: ArtifactClass::PolicyBundle,
            storage_posture: BundleStoragePosture::AtRest,
            tenant_id: tenant_id.clone(),
            created_at_epoch_secs: req.created_at_epoch_secs,
            crypto_profile: req.crypto_profile,
            crypto_profile_epoch: req.crypto_profile_epoch,
            crypto_selection_ref: req.crypto_selection_ref,
            root_chain: req.root_chain.clone(),
            timestamp_version: req.timestamp_version,
            timestamp_expires_at_epoch_secs: req.timestamp_expires_at_epoch_secs,
            snapshot_version: req.snapshot_version,
            snapshot_expires_at_epoch_secs: req.snapshot_expires_at_epoch_secs,
            targets_version: req.targets_version,
            targets_expires_at_epoch_secs: req.targets_expires_at_epoch_secs,
            objects: req.objects.clone(),
            limits: req.limits,
            role_signers: req.role_signers,
            signer: req.signer,
            verifier: req.verifier,
        };
        let Err(at_rest_err) = export_mnb1_bundle(&at_rest_req) else {
            return Err("expected at-rest bundle export to fail closed".into());
        };
        assert_eq!(
            at_rest_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(at_rest_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        assert!(at_rest_err.to_string().contains("bundle-at-rest"));

        at_rest_req.storage_posture = BundleStoragePosture::EphemeralTransit;
        at_rest_req.artifact_class = ArtifactClass::StateSnapshot;
        let Err(backup_err) = export_mnb1_bundle(&at_rest_req) else {
            return Err("expected state-snapshot bundle export to fail closed".into());
        };
        assert_eq!(
            backup_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(backup_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        assert!(backup_err.to_string().contains("backup"));

        at_rest_req.artifact_class = ArtifactClass::EvidenceExport;
        let Err(evidence_err) = export_mnb1_bundle(&at_rest_req) else {
            return Err("expected evidence-export bundle export to fail closed".into());
        };
        assert_eq!(
            evidence_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(evidence_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        assert!(evidence_err.to_string().contains("evidence-with-PII"));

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
        const { assert!(ImportedBundleReport::STORAGE_MUTATED) };
        const { assert!(CommittedImportPlanInput::STORAGE_MUTATED) };
        const { assert!(!VerifiedImportPlanInput::AUTO_APPLY_PERMITTED) };
        const { assert!(VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT == 0) };
        assert_eq!(verified_only.manifest().bundle_id, "bundle-app-01");
        assert_eq!(verified_only.active_root().version, 1);
        assert_eq!(verified_only.active_root_sha512(), &root_sha512);
        assert_eq!(verified_only.final_floor_checkpoint().epoch, 1);
        assert_eq!(verified_only.timestamp_version(), 7);
        assert_eq!(verified_only.snapshot_version(), 5);
        assert_eq!(verified_only.targets_version(), 3);
        assert_eq!(verified_only.verified_object_digests().len(), 1);
        assert_eq!(verified_only.verified_evidence_count(), 0);

        let mut noop = NoopVerifySink;
        noop.abort_staged(VerifiedToken);

        let mut sink = MemBundleSink { committed: None };
        let imported = import_mnb1_bundle(&exported.archive_bytes, &policy, &mut sink)?;
        let committed_ref = imported.committed_input().verified_input();
        assert_eq!(committed_ref.manifest().bundle_id, "bundle-app-01");
        assert_eq!(
            committed_ref.manifest_sha512(),
            verified_only.manifest_sha512()
        );
        assert_eq!(
            committed_ref.timestamp_sha512(),
            verified_only.timestamp_sha512()
        );
        assert_eq!(
            committed_ref.snapshot_sha512(),
            verified_only.snapshot_sha512()
        );
        assert_eq!(
            committed_ref.targets_sha512(),
            verified_only.targets_sha512()
        );
        assert_eq!(committed_ref.provenance(), verified_only.provenance());
        assert_eq!(
            imported
                .into_committed_input()
                .into_verified_input()
                .manifest_sha512(),
            verified_only.manifest_sha512()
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

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let admitted_payload = AdmittedUnprotectedPayload::from_clear(&Clear::new(tenant_id));
        let env = seal_unprotected_recipient_envelope(
            &admitted_payload,
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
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
        assert_eq!(opened.public_header, b"hdr");
        assert_eq!(opened.plaintext.as_slice(), admitted_payload.as_bytes());

        // Protected origin payloads and plans with extension fields cannot be admitted into
        // `AdmittedUnprotectedPayload`, preventing them from ever reaching `mne2` sealing.
        let sealed_ref_plan = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-sealed-01","sealed_refs":["env-1"],"actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1}]}"#
        );
        for origin in [
            OriginPayload::EscrowSecret(b"protected"),
            OriginPayload::Backup(b"protected"),
            OriginPayload::SealedResourceValue(b"protected"),
            OriginPayload::EvidenceWithPii(b"protected"),
            OriginPayload::PlanWithSealedRefs(b"protected"),
            OriginPayload::BundleAtRest(b"protected"),
            OriginPayload::PlanBytes(sealed_ref_plan.as_bytes()),
        ] {
            let Err(admit_err) = AdmittedUnprotectedPayload::admit_origin(&origin) else {
                return Err("expected protected origin admission refusal".into());
            };
            assert_eq!(
                admit_err.exit_code(),
                MunioExitCode::CryptoProfileUnavailable
            );
            assert_eq!(admit_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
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
            &admitted_payload,
            "sender-1",
            "receiver-1",
            b"hdr",
            &pub_keys,
            &kems,
            &aead,
            0,
        ) else {
            return Err("expected zero-chunk-size seal failure".into());
        };
        assert_eq!(bad_chunk.code(), "envelope_seal_failed");
        assert_eq!(bad_chunk.exit_code(), MunioExitCode::PolicyRefused);
        Ok(())
    }

    #[test]
    fn verify_mnb1_bundle_reports_non_zero_verified_evidence_count()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_evidence::verifier::{
            EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
        };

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

        let tenant_id = TenantId::parse("01941000-0000-7000-8000-000000000001")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (mut root, signers) = build_role_keys(suite);
        root.artifact_class = ArtifactClass::EvidenceExport;
        let root_bytes = root.to_mcj1_bytes()?;
        let root_sha512: Sha512Digest = try_sha512(&root_bytes)?;
        let sig = DeterministicTestSig;

        let evidence_bytes = br#"{"schema_version":"0.2","record_id":"rec-app-ev-01","tenant_id":"01941000-0000-7000-8000-000000000001","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null,"recovery_generation":1},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"mns3","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444"},"subject":{"kind":"asset","id":"asset-01"},"profile":"inventory-observation","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"inventory_schema_version":"0.2","snapshot_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","result":{"status":"collected"}}"#.to_vec();

        let exported = export_bundle(&ExportRequest {
            bundle_id: "bundle-app-ev-01".to_owned(),
            artifact_class: ArtifactClass::EvidenceExport,
            tenant_id: tenant_id.clone(),
            created_at_epoch_secs: 1_750_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 0,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            root_chain: vec![root.clone()],
            timestamp_version: 9,
            timestamp_expires_at_epoch_secs: 2_000_000_000,
            snapshot_version: 8,
            snapshot_expires_at_epoch_secs: 2_000_000_000,
            targets_version: 4,
            targets_expires_at_epoch_secs: 2_000_000_000,
            objects: vec![ExportObject {
                algorithm: ObjectDigestAlgorithm::Sha256,
                content_kind: EntryContentKind::EvidenceRecord,
                data: evidence_bytes,
                extra_fields: BTreeMap::new(),
            }],
            manifest_extra_fields: BTreeMap::new(),
            limits: BundleLimits::default(),
            role_signers: &signers,
            signer: &sig,
            verifier: &sig,
        })?;

        let mut pinned_roots = BTreeMap::new();
        pinned_roots.insert(
            ArtifactClass::EvidenceExport,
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
        let ev_verifier = AcceptEvidenceVerifier;
        let policy = ImportPolicy {
            destination_tenant_id: tenant_id,
            pinned_roots,
            limits: BundleLimits::default(),
            now_epoch_secs: 1_750_000_010,
            max_clock_skew_secs: 300,
            adoption: None,
            adoption_authority_keys: BTreeMap::new(),
            verifier: &sig,
            evidence_verifier: Some(&ev_verifier),
            expected_governance_trust_root: None,
            verified_profile_selection: None,
            verified_profile_exceptions: &[],
            expected_crypto_profile: None,
            min_crypto_profile_epoch: 0,
        };

        let verified = verify_mnb1_bundle(&exported.archive_bytes, &policy)?;
        assert_eq!(verified.timestamp_version(), 9);
        assert_eq!(verified.snapshot_version(), 8);
        assert_eq!(verified.targets_version(), 4);
        assert_eq!(verified.verified_evidence_count(), 1);
        Ok(())
    }

    #[test]
    fn export_mnb1_bundle_classifies_every_artifact_class_under_both_storage_postures()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let sig = DeterministicTestSig;
        let obj = UnprotectedExportObject::new(
            ObjectDigestAlgorithm::Sha256,
            AdmittedUnprotectedPayload::from_clear(&Clear::new(tenant_id.clone())),
        );

        let all_classes: [(ArtifactClass, Option<PayloadClass>); 6] = [
            (ArtifactClass::PolicyBundle, None),
            (ArtifactClass::PackageCatalog, None),
            (ArtifactClass::CompliancePack, None),
            (ArtifactClass::TrustUpdate, None),
            (ArtifactClass::StateSnapshot, Some(PayloadClass::Backup)),
            (
                ArtifactClass::EvidenceExport,
                Some(PayloadClass::EvidenceWithPii),
            ),
        ];

        for (artifact_class, ephemeral_protected_class) in all_classes {
            let (mut root, signers) = build_role_keys(suite);
            root.artifact_class = artifact_class;

            let ephemeral_features = derive_export_payload_features(
                BundleStoragePosture::EphemeralTransit,
                artifact_class,
            );
            let ephemeral_cls = OriginClassification::from_features(&ephemeral_features);
            let expected_ephemeral = ephemeral_protected_class.unwrap_or(PayloadClass::Unprotected);
            assert_eq!(ephemeral_cls.payload_class, expected_ephemeral);

            let at_rest_features =
                derive_export_payload_features(BundleStoragePosture::AtRest, artifact_class);
            let at_rest_cls = OriginClassification::from_features(&at_rest_features);
            assert!(at_rest_cls.is_protected());
            assert!(at_rest_features.is_bundle_at_rest);

            let base_req = |storage_posture| UnprotectedExportRequest {
                bundle_id: format!("bundle-{}", artifact_class.as_str()),
                artifact_class,
                storage_posture,
                tenant_id: tenant_id.clone(),
                created_at_epoch_secs: 1_750_000_000,
                crypto_profile: CryptoProfile::HybridDefenseInDepth,
                crypto_profile_epoch: 0,
                crypto_selection_ref: None,
                root_chain: vec![root.clone()],
                timestamp_version: 1,
                timestamp_expires_at_epoch_secs: 2_000_000_000,
                snapshot_version: 1,
                snapshot_expires_at_epoch_secs: 2_000_000_000,
                targets_version: 1,
                targets_expires_at_epoch_secs: 2_000_000_000,
                objects: vec![obj.clone()],
                limits: BundleLimits::default(),
                role_signers: &signers,
                signer: &sig,
                verifier: &sig,
            };

            let ephemeral_res =
                export_mnb1_bundle(&base_req(BundleStoragePosture::EphemeralTransit));
            if let Some(protected_class) = ephemeral_protected_class {
                let Err(err) = ephemeral_res else {
                    return Err(format!(
                        "expected {} ephemeral export to fail closed",
                        artifact_class.as_str()
                    )
                    .into());
                };
                assert_eq!(err.exit_code(), MunioExitCode::CryptoProfileUnavailable);
                assert_eq!(err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
                assert!(err.to_string().contains(protected_class.as_str()));
            } else {
                let exported = ephemeral_res?;
                assert!(!exported.archive_bytes.is_empty());
                let manifest_json = std::str::from_utf8(&exported.manifest_bytes)?;
                assert!(manifest_json.contains(artifact_class.as_str()));
            }

            let Err(at_rest_err) = export_mnb1_bundle(&base_req(BundleStoragePosture::AtRest))
            else {
                return Err(format!(
                    "expected {} at-rest export to fail closed",
                    artifact_class.as_str()
                )
                .into());
            };
            assert_eq!(
                at_rest_err.exit_code(),
                MunioExitCode::CryptoProfileUnavailable
            );
            assert_eq!(at_rest_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        }
        Ok(())
    }
}
