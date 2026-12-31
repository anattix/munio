//! Fail-closed `MNB-1` TUF verify-before-plan import transaction, cross-tenant provenance-preserving
//! adoption ceremony, embedded evidence validation, and storage-neutral atomic staging sink.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::JsonValue;
use munio_contracts::ports::FloorCheckpoint;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    SuiteAvailability, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_custody::protection::{
    ProductionHqcStopGate, ProtectedEnvelopeBackend, ProtectedSealError,
};
use munio_evidence::verifier::{EvidenceSignatureVerifier, verify_evidence_authenticated};
use munio_kernel::KernelError;
use munio_kernel::trust::evaluate_trust_floor;

use crate::error::BundleError;
use crate::limits::BundleLimits;
use crate::manifest::{
    ArtifactClass, BundleManifest, BundleRole, CryptoKeyIdentity, DetachedSignatureFile,
    EntryContentKind, EntryPathClass, ObjectDigestAlgorithm, TargetFileDigest, TufRootMetadata,
    TufSnapshotMetadata, TufTargetsMetadata, TufTimestampMetadata, classify_entry_path,
    is_valid_key_id,
};
use crate::ustar::{BorrowedArchiveEntry, read_mnb1_archive_borrowed};

/// Maximum permitted clock uncertainty window (`1` hour) for bounded expiry verification.
pub const MAX_CLOCK_SKEW_SECS: u64 = 3_600;

/// Default bounded clock uncertainty window (`5` minutes).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;

/// Out-of-band pinned trust root state for one [`ArtifactClass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTrustRoot {
    /// Pinned TUF root metadata document.
    pub root: TufRootMetadata,
    /// Exact SHA-512 digest of the canonical bytes of `root`.
    pub root_sha512: Sha512Digest,
    /// Local monotonic trust-floor checkpoint, if already initialized.
    pub local_floor_checkpoint: Option<FloorCheckpoint>,
    /// Independent freshness-anchor trust-floor checkpoint, if configured.
    pub anchor_floor_checkpoint: Option<FloorCheckpoint>,
    /// Highest previously admitted timestamp metadata version (`0` if none yet).
    pub last_timestamp_version: u64,
    /// SHA-512 digest of the canonical bytes of the highest previously admitted timestamp metadata
    /// (required when `last_timestamp_version > 0`, must be `None` when `0`).
    pub last_timestamp_sha512: Option<Sha512Digest>,
    /// Highest previously admitted snapshot metadata version (`0` if none yet).
    pub last_snapshot_version: u64,
    /// SHA-512 digest of the canonical bytes of the highest previously admitted snapshot metadata
    /// (required when `last_snapshot_version > 0`, must be `None` when `0`).
    pub last_snapshot_sha512: Option<Sha512Digest>,
    /// Highest previously admitted targets metadata version (`0` if none yet).
    pub last_targets_version: u64,
    /// SHA-512 digest of the canonical bytes of the highest previously admitted targets metadata
    /// (required when `last_targets_version > 0`, must be `None` when `0`).
    pub last_targets_sha512: Option<Sha512Digest>,
    /// Highest previously admitted `manifest.crypto_profile_epoch` (`0` at genesis / none yet).
    ///
    /// Callers must persist `VerifiedImportPlanInput::manifest().crypto_profile_epoch` into this
    /// field across imports so previously signed lower-epoch (including genesis epoch `0`)
    /// manifests cannot roll back cryptographic profile epochs even when
    /// [`ImportPolicy::expected_crypto_profile`] is `None` or
    /// [`ImportPolicy::min_crypto_profile_epoch`] is `0`.
    pub last_crypto_profile_epoch: u64,
}

/// Authorized key-set for verifying a cross-tenant adoption ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionAuthorityKeySet {
    /// Logical identifier of the adoption authority key-set.
    pub key_id: String,
    /// Composite signature suite used by this authority.
    pub suite: SignatureSuite,
    /// Ordered component public keys matching `suite.component_algorithms()`.
    pub components: Vec<TrustedComponentKey>,
}

/// Explicit, signed foreign-tenant adoption ceremony authorizing read-only provenance-preserving
/// import into a destination tenant with zero execution authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignTenantAdoption {
    /// Source tenant declared by the bundle manifest.
    pub source_tenant_id: TenantId,
    /// Destination tenant receiving the adopted bundle.
    pub destination_tenant_id: TenantId,
    /// Logical bundle identifier bound by the ceremony.
    pub adopted_bundle_id: String,
    /// Logical key identifier of the signing adoption authority.
    pub authority_key_id: String,
    /// Must always be `false`: adoption never grants execution authority.
    pub grant_execution_authority: bool,
    /// Must always be `true`: original tenant provenance is preserved verbatim.
    pub preserve_provenance: bool,
    /// Signed co-signature envelope under [`SignatureDomain::TenantAuthorization`].
    pub signature_envelope: CoSignatureEnvelope,
    /// Optional signed exception reference for reduced-diversity suites.
    pub exception_ref: Option<Sha512Digest>,
    /// Optional explicit assurance label for policy verification.
    pub assurance_label: Option<AssuranceLabel>,
}

/// Compute the deterministic canonical MCJ-1 signing subject for a foreign-tenant adoption
/// ceremony, binding `source_tenant_id`, `destination_tenant_id`, `adopted_bundle_id`,
/// `manifest_sha512`, and `grant_execution_authority = false`.
///
/// # Errors
///
/// Returns [`BundleError::Mcj1`] if canonical encoding fails.
pub fn encode_adoption_signing_subject(
    source_tenant_id: &TenantId,
    destination_tenant_id: &TenantId,
    adopted_bundle_id: &str,
    manifest_sha512: &Sha512Digest,
) -> Result<Vec<u8>, BundleError> {
    let mut map = BTreeMap::new();
    map.insert(
        "ceremony".to_owned(),
        JsonValue::String("mnb1-foreign-tenant-adoption".to_owned()),
    );
    map.insert(
        "source_tenant_id".to_owned(),
        JsonValue::String(source_tenant_id.as_str().to_owned()),
    );
    map.insert(
        "destination_tenant_id".to_owned(),
        JsonValue::String(destination_tenant_id.as_str().to_owned()),
    );
    map.insert(
        "adopted_bundle_id".to_owned(),
        JsonValue::String(adopted_bundle_id.to_owned()),
    );
    map.insert(
        "manifest_sha512".to_owned(),
        JsonValue::String(manifest_sha512.to_hex()),
    );
    map.insert(
        "grant_execution_authority".to_owned(),
        JsonValue::Bool(false),
    );
    map.insert("preserve_provenance".to_owned(), JsonValue::Bool(true));
    Ok(JsonValue::Object(map).to_canonical_string()?.into_bytes())
}

/// Caller-supplied verification and admission policy for an `MNB-1` import transaction.
pub struct ImportPolicy<'a> {
    /// Destination tenant receiving the verified bundle.
    pub destination_tenant_id: TenantId,
    /// Out-of-band pinned trust roots indexed by [`ArtifactClass`].
    pub pinned_roots: BTreeMap<ArtifactClass, PinnedTrustRoot>,
    /// Archive and manifest size/count bounds.
    pub limits: BundleLimits,
    /// Current Unix epoch seconds for expiry and future-timestamp checks.
    pub now_epoch_secs: u64,
    /// Bounded clock-skew tolerance in seconds (`<= MAX_CLOCK_SKEW_SECS`).
    pub max_clock_skew_secs: u64,
    /// Optional signed foreign-tenant adoption ceremony when importing across tenants.
    pub adoption: Option<ForeignTenantAdoption>,
    /// Trusted adoption authority keys indexed by `key_id`.
    pub adoption_authority_keys: BTreeMap<String, AdoptionAuthorityKeySet>,
    /// Pure-Rust cryptographic signature verifier for TUF and adoption co-signatures.
    pub verifier: &'a dyn SignatureVerifier,
    /// Optional authenticated evidence verifier (required when any embedded evidence entry exists).
    pub evidence_verifier: Option<&'a dyn EvidenceSignatureVerifier>,
    /// Caller-configured governance trust root binding required whenever a verified profile
    /// selection or exception witness is evaluated.
    pub expected_governance_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Cryptographically verified profile-selection witness matching `manifest.crypto_selection_ref`
    /// for non-genesis epochs or non-default profiles.
    pub verified_profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Cryptographically verified profile-exception witnesses available to satisfy any detached
    /// signature or adoption `exception_ref`.
    pub verified_profile_exceptions: &'a [VerifiedProfileException],
    /// Optional policy-enforced cryptographic profile (`None` permits any manifest profile that
    /// satisfies governance profile-selection witness verification).
    pub expected_crypto_profile: Option<CryptoProfile>,
    /// Minimum permitted `manifest.crypto_profile_epoch` (`0` allows genesis epoch unless
    /// [`PinnedTrustRoot::last_crypto_profile_epoch`] requires a higher persisted epoch).
    ///
    /// Callers should persist `VerifiedImportPlanInput::manifest().crypto_profile_epoch` into
    /// [`PinnedTrustRoot::last_crypto_profile_epoch`] (and may additionally supply a stricter
    /// policy floor here) to prevent cross-epoch rollback between epochs of the same profile.
    pub min_crypto_profile_epoch: u64,
}

/// Verified tenant provenance produced by an `MNB-1` import transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantProvenance {
    /// Bundle originated from and targets the same tenant.
    Native {
        /// Owning tenant identifier.
        tenant_id: TenantId,
    },
    /// Bundle originated from a foreign tenant and passed an explicit signed adoption ceremony
    /// with original provenance preserved and zero execution authority granted.
    Adopted {
        /// Original tenant recorded in the bundle manifest.
        source_tenant_id: TenantId,
        /// Receiving tenant verified during import.
        destination_tenant_id: TenantId,
        /// Logical adoption authority key identifier.
        authority_key_id: String,
    },
}

/// Fully verified staged bundle payload handed to a storage-neutral [`BundleImportSink`].
///
/// Payload slices borrow directly from the caller's verified `MNB-1` archive buffer to avoid
/// duplicating full bundle contents in memory prior to sink streaming. Retaining the full verified
/// manifest, TUF metadata chain, content-addressed objects, and detached signatures enables
/// deterministic key-free lossless re-export from committed storage via
/// [`crate::roundtrip::reexport_committed_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBundlePayload<'a> {
    /// Verified manifest.
    ///
    /// Callers must persist `manifest.crypto_profile_epoch` into
    /// [`PinnedTrustRoot::last_crypto_profile_epoch`] (and/or
    /// [`ImportPolicy::min_crypto_profile_epoch`]) so subsequent imports reject lower-epoch
    /// cryptographic profile replays.
    pub manifest: BundleManifest,
    /// Exact canonical `manifest.json` bytes borrowed from the verified archive buffer.
    pub manifest_bytes: &'a [u8],
    /// SHA-512 digest of `manifest_bytes`.
    pub manifest_sha512: Sha512Digest,
    /// Authenticated out-of-band pinned TUF root metadata used to verify this import.
    ///
    /// Retained strictly as out-of-band trust-boundary context (separate from archive entries and
    /// never serialized into the archive) so [`crate::roundtrip::reexport_committed_bundle`] can
    /// validate the verified/unverified root split and authorize prior-root signatures when the
    /// archive omits the pinned root entry and starts at `pinned_root.version + 1`.
    pub pinned_root: TufRootMetadata,
    /// Exact SHA-512 digest of the canonical MCJ-1 bytes of [`Self::pinned_root`].
    pub pinned_root_sha512: Sha512Digest,
    /// Active verified TUF root metadata after any verified root rotations.
    pub active_root: TufRootMetadata,
    /// Exact canonical active root bytes borrowed from the verified archive buffer.
    pub active_root_bytes: &'a [u8],
    /// SHA-512 digest of `active_root_bytes`.
    pub active_root_sha512: Sha512Digest,
    /// Verified TUF root chain (`trust/root/<version>.json`) starting at the out-of-band pinned
    /// root version (`version >= pinned.root.version`), covering the pinned root and any verified
    /// cross-signed `N -> N+1` rotations.
    ///
    /// Pre-pin archival roots (`version < pinned.root.version`) never appear in this map; they are
    /// exposed separately in [`Self::unverified_pre_pin_roots`].
    pub trust_roots: BTreeMap<u64, &'a [u8]>,
    /// Explicitly unverified pre-pin archival TUF roots (`trust/root/<version>.json` with
    /// `version < pinned.root.version`) carried in the archive strictly for lossless byte-identical
    /// re-export.
    ///
    /// These documents are covered by the authenticated `manifest.json` hash list, but they are
    /// **not** cryptographically authenticated as historical trust roots by the pinned root and
    /// must never be treated as verified trust anchors.
    pub unverified_pre_pin_roots: BTreeMap<u64, &'a [u8]>,
    /// Exact canonical `trust/timestamp.json` bytes borrowed from the verified archive buffer.
    pub timestamp_bytes: &'a [u8],
    /// Exact canonical `trust/snapshot.json` bytes borrowed from the verified archive buffer.
    pub snapshot_bytes: &'a [u8],
    /// Exact canonical `trust/targets.json` bytes borrowed from the verified archive buffer.
    pub targets_bytes: &'a [u8],
    /// Verified content-addressed objects borrowed from the verified archive buffer, keyed by
    /// canonical archive path.
    pub objects: BTreeMap<String, &'a [u8]>,
    /// Complete verified detached signature files (`signatures/...`) borrowed from the archive,
    /// keyed by canonical archive path.
    pub signatures: BTreeMap<String, &'a [u8]>,
    /// Exact verified `MNB-1` archive byte buffer.
    pub archive_bytes: &'a [u8],
    /// SHA-512 digest of `archive_bytes`.
    pub archive_sha512: Sha512Digest,
    /// Verified tenant provenance.
    pub provenance: TenantProvenance,
}

/// Storage-neutral atomic staging, fsync, and commit sink for verified `MNB-1` bundles.
///
/// `munio-bundle` owns no filesystem or database storage directly; callers inject a sink adapter
/// (for example `munio-store-local` or an in-memory test double). The verifier calls `stage_bundle`,
/// `fsync_staged`, and `commit_staged` **only after** every cryptographic, TUF, tenant, protection,
/// and evidence check passes.
pub trait BundleImportSink {
    /// Opaque handle representing a staged, uncommitted bundle transaction.
    type StagedToken;

    /// Stage verified bundle contents into an uncommitted isolated area.
    ///
    /// # Errors
    ///
    /// Returns a static diagnostic detail on staging I/O failure.
    fn stage_bundle(
        &mut self,
        payload: &StagedBundlePayload<'_>,
    ) -> Result<Self::StagedToken, &'static str>;

    /// Durably fsync all staged bundle files and directories before atomic promotion.
    ///
    /// # Errors
    ///
    /// Returns a static diagnostic detail on fsync failure.
    fn fsync_staged(&mut self, token: &Self::StagedToken) -> Result<(), &'static str>;

    /// Atomically commit the fsynced bundle into durable storage.
    ///
    /// # Errors
    ///
    /// Returns a static diagnostic detail alongside the uncommitted token on atomic commit failure
    /// so the caller invokes [`Self::abort_staged`] and leaves zero staged residue.
    fn commit_staged(
        &mut self,
        token: Self::StagedToken,
    ) -> Result<(), (&'static str, Self::StagedToken)>;

    /// Roll back and clean up an uncommitted staged transaction after a post-stage failure.
    fn abort_staged(&mut self, token: Self::StagedToken);
}

/// Verified, non-executing plan input returned by [`verify_and_import_bundle`].
///
/// Import strictly verifies and stages immutable bundle inputs; by construction it never
/// auto-applies desired state ([`Self::AUTO_APPLY_PERMITTED`] is always `false`) and never imports
/// approvals ([`Self::IMPORTED_APPROVALS_COUNT`] is always `0`). All fields are private and exposed
/// solely via read-only getters so downstream callers can neither forge nor mutate verified
/// provenance, digests, roots, or checkpoints after [`verify_and_import_bundle`] succeeds:
///
/// ```compile_fail
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn mutate(mut verified: VerifiedImportPlanInput) {
///     verified.verified_evidence_count = 99;
/// }
/// ```
///
/// Verified import inputs expose neither execution nor approval-import APIs:
///
/// ```compile_fail
/// use munio_bundle::VerifiedImportPlanInput;
///
/// fn execute(verified: VerifiedImportPlanInput) {
///     verified.execute();
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImportPlanInput {
    manifest: BundleManifest,
    manifest_sha512: Sha512Digest,
    active_root: TufRootMetadata,
    active_root_sha512: Sha512Digest,
    final_floor_checkpoint: FloorCheckpoint,
    timestamp_version: u64,
    timestamp_sha512: Sha512Digest,
    snapshot_version: u64,
    snapshot_sha512: Sha512Digest,
    targets_version: u64,
    targets_sha512: Sha512Digest,
    provenance: TenantProvenance,
    verified_object_digests: BTreeMap<String, Sha512Digest>,
    verified_evidence_count: usize,
}

impl VerifiedImportPlanInput {
    /// Structural invariant enforced by construction: bundle import never auto-applies plans.
    pub const AUTO_APPLY_PERMITTED: bool = false;

    /// Structural invariant enforced by construction: bundle import never imports approvals.
    pub const IMPORTED_APPROVALS_COUNT: usize = 0;

    /// Returns the verified bundle manifest.
    ///
    /// Callers must persist `manifest().crypto_profile_epoch` into
    /// [`PinnedTrustRoot::last_crypto_profile_epoch`] (and/or
    /// [`ImportPolicy::min_crypto_profile_epoch`]) so subsequent imports reject lower-epoch
    /// cryptographic profile replays.
    #[must_use]
    pub const fn manifest(&self) -> &BundleManifest {
        &self.manifest
    }

    /// Returns the SHA-512 digest of `manifest.json`.
    #[must_use]
    pub const fn manifest_sha512(&self) -> &Sha512Digest {
        &self.manifest_sha512
    }

    /// Returns the active TUF root after any verified `N -> N+1` rotations.
    #[must_use]
    pub const fn active_root(&self) -> &TufRootMetadata {
        &self.active_root
    }

    /// Returns the SHA-512 digest of canonical verified active root bytes for caller persistence.
    #[must_use]
    pub const fn active_root_sha512(&self) -> &Sha512Digest {
        &self.active_root_sha512
    }

    /// Returns the final verified local trust-floor checkpoint bound to `active_root`.
    #[must_use]
    pub const fn final_floor_checkpoint(&self) -> &FloorCheckpoint {
        &self.final_floor_checkpoint
    }

    /// Returns the verified timestamp metadata version.
    #[must_use]
    pub const fn timestamp_version(&self) -> u64 {
        self.timestamp_version
    }

    /// Returns the SHA-512 digest of canonical verified `trust/timestamp.json` bytes.
    #[must_use]
    pub const fn timestamp_sha512(&self) -> &Sha512Digest {
        &self.timestamp_sha512
    }

    /// Returns the verified snapshot metadata version.
    #[must_use]
    pub const fn snapshot_version(&self) -> u64 {
        self.snapshot_version
    }

    /// Returns the SHA-512 digest of canonical verified `trust/snapshot.json` bytes.
    #[must_use]
    pub const fn snapshot_sha512(&self) -> &Sha512Digest {
        &self.snapshot_sha512
    }

    /// Returns the verified targets metadata version.
    #[must_use]
    pub const fn targets_version(&self) -> u64 {
        self.targets_version
    }

    /// Returns the SHA-512 digest of canonical verified `trust/targets.json` bytes.
    #[must_use]
    pub const fn targets_sha512(&self) -> &Sha512Digest {
        &self.targets_sha512
    }

    /// Returns the verified tenant provenance.
    #[must_use]
    pub const fn provenance(&self) -> &TenantProvenance {
        &self.provenance
    }

    /// Returns the verified content-addressed object SHA-512 digests keyed by canonical archive
    /// path.
    #[must_use]
    pub const fn verified_object_digests(&self) -> &BTreeMap<String, Sha512Digest> {
        &self.verified_object_digests
    }

    /// Returns the number of embedded evidence records validated via `munio-evidence`.
    #[must_use]
    pub const fn verified_evidence_count(&self) -> usize {
        self.verified_evidence_count
    }
}

fn check_expiry(
    expires_at_epoch_secs: u64,
    now_epoch_secs: u64,
    max_clock_skew_secs: u64,
    role: &'static str,
) -> Result<(), BundleError> {
    if now_epoch_secs > expires_at_epoch_secs.saturating_add(max_clock_skew_secs) {
        return Err(BundleError::ExpiredMetadata { role });
    }
    Ok(())
}

fn bind_verified_selection<'a, T>(
    manifest_ref: Option<Sha512Digest>,
    witness: Option<&'a T>,
    digest_of: impl FnOnce(&'a T) -> &'a Sha512Digest,
) -> Result<Option<&'a T>, BundleError> {
    match (manifest_ref, witness) {
        (None, None) => Ok(None),
        (Some(expected), Some(verified)) if *digest_of(verified) == expected => Ok(Some(verified)),
        _ => Err(BundleError::TrustChainInvalid {
            detail: "manifest crypto_selection_ref disagrees with verified profile selection",
        }),
    }
}

fn bind_verified_exception<T>(
    expected_ref: Option<Sha512Digest>,
    witnesses: &[T],
    digest_of: impl Fn(&T) -> &Sha512Digest,
) -> Result<Option<&T>, BundleError> {
    let Some(expected) = expected_ref else {
        return Ok(None);
    };
    witnesses
        .iter()
        .find(|w| *digest_of(w) == expected)
        .map(Some)
        .ok_or(BundleError::TrustChainInvalid {
            detail: "signature exception_ref missing matching verified profile exception",
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Metadata monotonicity and anti-equivocation check needs explicit version, digest, and diagnostics"
)]
fn check_metadata_monotonicity_and_pinning(
    actual_version: u64,
    actual_sha512: Sha512Digest,
    pinned_version: u64,
    pinned_sha512: Option<Sha512Digest>,
    missing_digest_detail: &'static str,
    unexpected_digest_detail: &'static str,
    rollback_detail: &'static str,
    equivocation_detail: &'static str,
) -> Result<(), BundleError> {
    if pinned_version == 0 {
        if pinned_sha512.is_some() {
            return Err(BundleError::TrustChainInvalid {
                detail: unexpected_digest_detail,
            });
        }
        return Ok(());
    }
    let Some(expected_sha512) = pinned_sha512 else {
        return Err(BundleError::TrustChainInvalid {
            detail: missing_digest_detail,
        });
    };
    if actual_version < pinned_version {
        return Err(BundleError::MonotonicityViolation {
            detail: rollback_detail,
        });
    }
    if actual_version == pinned_version && actual_sha512 != expected_sha512 {
        return Err(BundleError::MonotonicityViolation {
            detail: equivocation_detail,
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Signature verification binds root key spec, profile, governance witnesses, and subject digests explicitly"
)]
fn verify_authorized_sig(
    role: BundleRole,
    root: &TufRootMetadata,
    target_path: &str,
    subject_bytes: &[u8],
    expected_sha256: Sha256Digest,
    expected_sha512: Sha512Digest,
    key_id: &str,
    sig_file: &DetachedSignatureFile,
    profile: CryptoProfile,
    profile_epoch: u64,
    verified_selection: Option<&VerifiedProfileSelection>,
    verified_exceptions: &[VerifiedProfileException],
    expected_governance_trust_root: Option<&GovernanceTrustRootBinding>,
    verifier: &dyn SignatureVerifier,
) -> Result<CryptoKeyIdentity, BundleError> {
    let expected_domain = role.expected_domain();
    let Some(key_spec) = root.keys.get(key_id) else {
        return Err(BundleError::TrustChainInvalid {
            detail: "authorized key missing from TUF root",
        });
    };
    if sig_file.suite != key_spec.suite || sig_file.domain != expected_domain {
        return Err(BundleError::TrustChainInvalid {
            detail: "detached signature suite or domain mismatch",
        });
    }
    if sig_file.subject_sha256 != expected_sha256 || sig_file.subject_sha512 != expected_sha512 {
        return Err(BundleError::DigestMismatch {
            path: BundleError::sanitize(target_path),
        });
    }
    let envelope = CoSignatureEnvelope {
        domain: sig_file.domain,
        suite: sig_file.suite,
        subject_sha256: sig_file.subject_sha256,
        subject_sha512: sig_file.subject_sha512,
        canonical_subject: subject_bytes.to_vec(),
        components: sig_file.components.clone(),
    };
    let verified_exception = bind_verified_exception(
        sig_file.exception_ref,
        verified_exceptions,
        VerifiedProfileException::digest,
    )?;
    let _decision = verify_cosignature_envelope_with_policy(
        &envelope,
        profile,
        expected_domain,
        key_spec.suite,
        profile_epoch,
        verified_selection,
        verified_exception,
        expected_governance_trust_root,
        sig_file.assurance_label,
        &key_spec.components,
        verifier,
    )?;
    Ok(key_spec.crypto_identity())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Role threshold verification requires explicit root, profile, governance witness, subject, and signature bindings"
)]
fn verify_role_threshold(
    role: BundleRole,
    root: &TufRootMetadata,
    target_path: &str,
    subject_bytes: &[u8],
    profile: CryptoProfile,
    profile_epoch: u64,
    verified_selection: Option<&VerifiedProfileSelection>,
    verified_exceptions: &[VerifiedProfileException],
    expected_governance_trust_root: Option<&GovernanceTrustRootBinding>,
    role_sigs: &BTreeMap<String, (DetachedSignatureFile, String)>,
    used_sig_paths: &mut BTreeSet<String>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), BundleError> {
    let Some(role_spec) = root.roles.get(&role) else {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF root missing role spec",
        });
    };
    let expected_sha256 = try_sha256(subject_bytes)?;
    let expected_sha512 = try_sha512(subject_bytes)?;
    let authorized: BTreeSet<&str> = role_spec.key_ids.iter().map(String::as_str).collect();

    let mut valid_signers: BTreeSet<CryptoKeyIdentity> = BTreeSet::new();
    for (key_id, (sig_file, sig_path)) in role_sigs {
        debug_assert_eq!(sig_file.target_path, target_path);
        if sig_file.role != role || sig_file.key_id != *key_id {
            return Err(BundleError::TrustChainInvalid {
                detail: "detached signature path/metadata mismatch",
            });
        }
        if !authorized.contains(key_id.as_str()) {
            continue;
        }
        let identity = verify_authorized_sig(
            role,
            root,
            target_path,
            subject_bytes,
            expected_sha256,
            expected_sha512,
            key_id,
            sig_file,
            profile,
            profile_epoch,
            verified_selection,
            verified_exceptions,
            expected_governance_trust_root,
            verifier,
        )?;
        if !valid_signers.insert(identity) {
            return Err(BundleError::TrustChainInvalid {
                detail: "duplicate cryptographic signer key identity for TUF role",
            });
        }
        used_sig_paths.insert(sig_path.clone());
    }

    if valid_signers.len() < role_spec.threshold {
        return Err(BundleError::TrustChainInvalid {
            detail: "insufficient valid signatures for TUF role threshold",
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Historical root signature verification binds prior root keys, governance witnesses, and subject digests explicitly"
)]
fn verify_optional_historical_root_sigs(
    authorized_roots: &[&TufRootMetadata],
    root_path: &str,
    root_bytes: &[u8],
    profile: CryptoProfile,
    profile_epoch: u64,
    verified_selection: Option<&VerifiedProfileSelection>,
    verified_exceptions: &[VerifiedProfileException],
    expected_governance_trust_root: Option<&GovernanceTrustRootBinding>,
    root_sigs: &BTreeMap<String, (DetachedSignatureFile, String)>,
    used_sig_paths: &mut BTreeSet<String>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), BundleError> {
    if root_sigs.is_empty() {
        return Ok(());
    }
    let expected_sha256 = try_sha256(root_bytes)?;
    let expected_sha512 = try_sha512(root_bytes)?;
    for (key_id, (sig_file, sig_path)) in root_sigs {
        if used_sig_paths.contains(sig_path) {
            continue;
        }
        let Some(owner_root) = authorized_roots.iter().copied().find(|candidate| {
            candidate
                .roles
                .get(&BundleRole::Root)
                .is_some_and(|spec| spec.key_ids.iter().any(|k| k == key_id))
        }) else {
            continue;
        };
        let _identity = verify_authorized_sig(
            BundleRole::Root,
            owner_root,
            root_path,
            root_bytes,
            expected_sha256,
            expected_sha512,
            key_id,
            sig_file,
            profile,
            profile_epoch,
            verified_selection,
            verified_exceptions,
            expected_governance_trust_root,
            verifier,
        )?;
        used_sig_paths.insert(sig_path.clone());
    }
    Ok(())
}

/// Execute the full 7-step fail-closed `MNB-1` TUF verify-before-plan import transaction.
///
/// Enforces:
/// 1. Deterministic `MNB-1` ustar parsing, path confinement, collision checks, and `BundleLimits`.
/// 2. Strict `manifest.json` schema validation, dual-hash verification, content-addressed path
///    binding, and exact archive-set bijection.
/// 3. Out-of-band pinned trust root per [`ArtifactClass`], contiguous `N -> N+1` cross-signed root
///    rotation, and monotonic `munio-kernel` trust-floor enforcement.
/// 4. Complete TUF `timestamp -> snapshot -> targets -> manifest/objects` signature, version,
///    hash, role-threshold, and bounded clock-skew expiry chain (with zero unreferenced signature
///    files admitted).
/// 5. Destination tenant binding or signed provenance-preserving adoption ceremony with zero
///    execution authority, plus fail-closed protected-class custody stop-gate enforcement.
/// 6. Authenticated `munio-evidence` verification of every embedded evidence record.
/// 7. Storage-neutral atomic `stage -> fsync -> commit` (with `abort` on post-stage failure)
///    returning a non-executing [`VerifiedImportPlanInput`].
///
/// # Errors
///
/// Returns [`BundleError`] on any archive, schema, trust-chain, signature, expiry, monotonicity,
/// tenant, protection, evidence, or staging defect. No bytes are staged on any verification error.
#[expect(
    clippy::too_many_lines,
    reason = "Keeping the 7-step verify-before-plan sequence linear makes audit order unambiguous"
)]
pub fn verify_and_import_bundle<S: BundleImportSink>(
    archive_bytes: &[u8],
    policy: &ImportPolicy<'_>,
    sink: &mut S,
) -> Result<VerifiedImportPlanInput, BundleError> {
    if policy.now_epoch_secs == 0 || policy.max_clock_skew_secs > MAX_CLOCK_SKEW_SECS {
        return Err(BundleError::SchemaViolation {
            detail: "invalid import clock or clock-skew policy",
        });
    }

    // Archive parsing: parse deterministic MNB-1 ustar archive with zero payload copies under limits.
    let entries: Vec<BorrowedArchiveEntry<'_>> =
        read_mnb1_archive_borrowed(archive_bytes, policy.limits)?;

    let mut manifest_bytes_opt: Option<&[u8]> = None;
    let mut trust_roots: BTreeMap<u64, (&str, &[u8])> = BTreeMap::new();
    let mut timestamp_bytes_opt: Option<&[u8]> = None;
    let mut snapshot_bytes_opt: Option<&[u8]> = None;
    let mut targets_bytes_opt: Option<&[u8]> = None;
    let mut object_entries: BTreeMap<String, (ObjectDigestAlgorithm, String, &[u8])> =
        BTreeMap::new();
    let mut sig_by_target: BTreeMap<
        (BundleRole, String),
        BTreeMap<String, (DetachedSignatureFile, String)>,
    > = BTreeMap::new();
    let mut all_sig_bytes: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut archive_manifestable: BTreeMap<&str, &[u8]> = BTreeMap::new();

    for entry in &entries {
        let content_len_u64 =
            u64::try_from(entry.content.len()).map_err(|_| BundleError::SizeLimit {
                dimension: "single_object_bytes",
            })?;
        match classify_entry_path(&entry.path)? {
            EntryPathClass::Manifest => {
                if content_len_u64 > policy.limits.max_manifest_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "manifest_bytes",
                    });
                }
                manifest_bytes_opt = Some(entry.content);
            }
            EntryPathClass::TrustRoot { version } => {
                if content_len_u64 > policy.limits.max_single_object_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                trust_roots.insert(version, (&entry.path, entry.content));
                archive_manifestable.insert(&entry.path, entry.content);
            }
            EntryPathClass::TrustTimestamp => {
                if content_len_u64 > policy.limits.max_single_object_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                timestamp_bytes_opt = Some(entry.content);
            }
            EntryPathClass::TrustSnapshot => {
                if content_len_u64 > policy.limits.max_single_object_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                snapshot_bytes_opt = Some(entry.content);
            }
            EntryPathClass::TrustTargets => {
                if content_len_u64 > policy.limits.max_single_object_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                targets_bytes_opt = Some(entry.content);
            }
            EntryPathClass::Object {
                algorithm,
                digest_hex,
            } => {
                if content_len_u64 > policy.limits.max_single_object_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                object_entries.insert(entry.path.clone(), (algorithm, digest_hex, entry.content));
                archive_manifestable.insert(&entry.path, entry.content);
            }
            EntryPathClass::Signature {
                role,
                root_version,
                key_id,
            } => {
                if content_len_u64 > policy.limits.max_signature_file_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "signature_file_bytes",
                    });
                }
                if all_sig_bytes.len() >= policy.limits.max_detached_signatures {
                    return Err(BundleError::SizeLimit {
                        dimension: "detached_signatures",
                    });
                }
                let sig = DetachedSignatureFile::from_mcj1_bytes_with_max_depth(
                    entry.content,
                    policy.limits.max_nesting_depth,
                )?;
                if sig.role != role || sig.key_id != key_id {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "detached signature file role or key_id disagrees with path",
                    });
                }
                let expected_target = match (role, root_version) {
                    (BundleRole::Root, Some(ver)) => format!("trust/root/{ver}.json"),
                    (BundleRole::Timestamp, None) => "trust/timestamp.json".to_owned(),
                    (BundleRole::Snapshot, None) => "trust/snapshot.json".to_owned(),
                    (BundleRole::Targets, None) => "trust/targets.json".to_owned(),
                    (BundleRole::Manifest, None) => "manifest.json".to_owned(),
                    _ => {
                        return Err(BundleError::TrustChainInvalid {
                            detail: "detached signature path disagrees with target_path",
                        });
                    }
                };
                if sig.target_path != expected_target {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "detached signature path disagrees with target_path",
                    });
                }
                all_sig_bytes.insert(entry.path.clone(), entry.content);
                let target_sigs = sig_by_target.entry((role, expected_target)).or_default();
                if target_sigs
                    .insert(key_id, (sig, entry.path.clone()))
                    .is_some()
                {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "duplicate detached signature key_id for target",
                    });
                }
            }
        }
    }

    let manifest_bytes = manifest_bytes_opt.ok_or_else(|| BundleError::MissingEntry {
        path: "manifest.json".to_owned(),
    })?;
    let timestamp_bytes = timestamp_bytes_opt.ok_or_else(|| BundleError::MissingEntry {
        path: "trust/timestamp.json".to_owned(),
    })?;
    let snapshot_bytes = snapshot_bytes_opt.ok_or_else(|| BundleError::MissingEntry {
        path: "trust/snapshot.json".to_owned(),
    })?;
    let targets_bytes = targets_bytes_opt.ok_or_else(|| BundleError::MissingEntry {
        path: "trust/targets.json".to_owned(),
    })?;
    if trust_roots.is_empty() {
        return Err(BundleError::MissingEntry {
            path: "trust/root/1.json".to_owned(),
        });
    }

    // Manifest bijection: parse manifest, verify exact archive bijection, dual hashes, and CAS paths.
    let manifest = BundleManifest::from_mcj1_bytes_with_max_depth(
        manifest_bytes,
        policy.limits.max_nesting_depth,
    )?;
    if manifest.entries.len() > policy.limits.max_manifest_objects {
        return Err(BundleError::SizeLimit {
            dimension: "manifest_objects",
        });
    }
    if manifest.created_at_epoch_secs
        > policy
            .now_epoch_secs
            .saturating_add(policy.max_clock_skew_secs)
    {
        return Err(BundleError::SchemaViolation {
            detail: "manifest created_at_epoch_secs is beyond clock-skew tolerance",
        });
    }
    if let Some(expected_profile) = policy.expected_crypto_profile
        && manifest.crypto_profile != expected_profile
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "manifest crypto_profile disagrees with import policy",
        });
    }
    if manifest.crypto_profile_epoch < policy.min_crypto_profile_epoch {
        return Err(BundleError::MonotonicityViolation {
            detail: "manifest crypto_profile_epoch regressed below import policy minimum",
        });
    }
    let manifest_sha256 = try_sha256(manifest_bytes)?;
    let manifest_sha512 = try_sha512(manifest_bytes)?;

    let mut declared_paths: BTreeSet<&str> = BTreeSet::new();
    let mut verified_object_digests: BTreeMap<String, Sha512Digest> = BTreeMap::new();
    let mut verified_object_targets: BTreeMap<String, TargetFileDigest> = BTreeMap::new();
    let mut evidence_paths: Vec<&str> = Vec::new();

    for m_entry in &manifest.entries {
        declared_paths.insert(&m_entry.path);
        let Some(&payload) = archive_manifestable.get(m_entry.path.as_str()) else {
            return Err(BundleError::MissingEntry {
                path: BundleError::sanitize(&m_entry.path),
            });
        };
        let actual_len = u64::try_from(payload.len()).map_err(|_| BundleError::DigestMismatch {
            path: BundleError::sanitize(&m_entry.path),
        })?;
        if actual_len != m_entry.size {
            return Err(BundleError::DigestMismatch {
                path: BundleError::sanitize(&m_entry.path),
            });
        }
        let actual_sha256 = try_sha256(payload)?;
        let actual_sha512 = try_sha512(payload)?;
        if actual_sha256 != m_entry.sha256 || actual_sha512 != m_entry.sha512 {
            return Err(BundleError::DigestMismatch {
                path: BundleError::sanitize(&m_entry.path),
            });
        }
        if let Some((alg, expected_hex, _)) = object_entries.get(&m_entry.path) {
            let computed_hex = match alg {
                ObjectDigestAlgorithm::Sha256 => actual_sha256.to_hex(),
            };
            if computed_hex != *expected_hex {
                return Err(BundleError::DigestMismatch {
                    path: BundleError::sanitize(&m_entry.path),
                });
            }
            verified_object_digests.insert(m_entry.path.clone(), actual_sha512);
            verified_object_targets.insert(
                m_entry.path.clone(),
                TargetFileDigest {
                    size: actual_len,
                    sha256: actual_sha256,
                    sha512: actual_sha512,
                },
            );
        }
        if m_entry.content_kind == EntryContentKind::EvidenceRecord {
            evidence_paths.push(&m_entry.path);
        }
    }
    for &arch_path in archive_manifestable.keys() {
        if !declared_paths.contains(arch_path) {
            return Err(BundleError::UndeclaredEntry {
                path: BundleError::sanitize(arch_path),
            });
        }
    }

    // Root verification: out-of-band pinned root lookup, contiguous N -> N+1 cross-signed root rotation,
    // and monotonic trust-floor evaluation.
    let pinned = policy
        .pinned_roots
        .get(&manifest.artifact_class)
        .ok_or(BundleError::TrustRootUnpinned)?;
    pinned.root.validate()?;
    if pinned.root.artifact_class != manifest.artifact_class {
        return Err(BundleError::TrustChainInvalid {
            detail: "pinned trust root artifact_class mismatch",
        });
    }
    if manifest.crypto_profile_epoch < pinned.last_crypto_profile_epoch {
        return Err(BundleError::MonotonicityViolation {
            detail: "manifest crypto_profile_epoch regressed below pinned cryptographic profile epoch",
        });
    }

    if let Some(local) = pinned.local_floor_checkpoint.as_ref()
        && local.tenant_id != policy.destination_tenant_id
    {
        return Err(BundleError::TrustFloor(KernelError::TenantMismatch));
    }
    if let Some(anchor) = pinned.anchor_floor_checkpoint.as_ref()
        && anchor.tenant_id != policy.destination_tenant_id
    {
        return Err(BundleError::TrustFloor(KernelError::TenantMismatch));
    }

    let mut active_root = pinned.root.clone();
    let mut active_root_digest = pinned.root_sha512;
    let pinned_canonical_bytes = pinned.root.to_mcj1_bytes()?;
    let pinned_canonical_digest = try_sha512(&pinned_canonical_bytes)?;
    if pinned_canonical_digest != pinned.root_sha512 {
        return Err(BundleError::TrustChainInvalid {
            detail: "pinned trust root canonical digest disagrees with pinned root_sha512",
        });
    }
    if let Some(local) = pinned.local_floor_checkpoint.as_ref()
        && pinned.root.trust_floor_epoch == local.epoch
        && pinned.root_sha512 != local.state_digest
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "active root digest diverges from local trust-floor checkpoint at same epoch",
        });
    }
    let mut prev_archive_root_ver: Option<u64> = None;
    for &ver in trust_roots.keys() {
        if let Some(prev) = prev_archive_root_ver
            && Some(ver) != prev.checked_add(1)
        {
            return Err(BundleError::TrustChainInvalid {
                detail: "TUF root rotation skipped intermediate version",
            });
        }
        prev_archive_root_ver = Some(ver);
    }
    let max_archive_root_ver = trust_roots.keys().next_back().copied().unwrap_or(0);
    if max_archive_root_ver < pinned.root.version {
        return Err(BundleError::MonotonicityViolation {
            detail: "archive contains TUF root older than pinned version",
        });
    }

    let verified_selection = bind_verified_selection(
        manifest.crypto_selection_ref,
        policy.verified_profile_selection,
        VerifiedProfileSelection::digest,
    )?;
    let mut used_sig_paths: BTreeSet<String> = BTreeSet::new();
    let empty_role_sigs: BTreeMap<String, (DetachedSignatureFile, String)> = BTreeMap::new();

    let mut active_root_bytes_opt: Option<&[u8]> = None;
    let mut historical_roots: BTreeMap<u64, TufRootMetadata> = BTreeMap::new();
    let mut current_local_floor = pinned.local_floor_checkpoint.clone();
    let mut saw_authenticated_anchor_epoch =
        pinned
            .anchor_floor_checkpoint
            .as_ref()
            .is_some_and(|anchor| {
                pinned.root.trust_floor_epoch == anchor.epoch
                    && pinned.root_sha512 == anchor.state_digest
            });
    for (&ver, &(root_path, root_bytes)) in &trust_roots {
        let root_sigs = sig_by_target
            .get(&(BundleRole::Root, root_path.to_owned()))
            .unwrap_or(&empty_role_sigs);
        if ver < pinned.root.version {
            let hist_root = TufRootMetadata::from_mcj1_bytes_with_max_depth(
                root_bytes,
                policy.limits.max_nesting_depth,
            )?;
            if hist_root.artifact_class != manifest.artifact_class || hist_root.version != ver {
                return Err(BundleError::TrustChainInvalid {
                    detail: "historical TUF root version or artifact_class mismatch",
                });
            }
            let mut authorized_hist: Vec<&TufRootMetadata> = vec![&hist_root];
            if let Some(prev_ver) = ver.checked_sub(1)
                && let Some(prev_hist) = historical_roots.get(&prev_ver)
            {
                authorized_hist.push(prev_hist);
            }
            verify_optional_historical_root_sigs(
                &authorized_hist,
                root_path,
                root_bytes,
                manifest.crypto_profile,
                manifest.crypto_profile_epoch,
                verified_selection,
                policy.verified_profile_exceptions,
                policy.expected_governance_trust_root,
                root_sigs,
                &mut used_sig_paths,
                policy.verifier,
            )?;
            historical_roots.insert(ver, hist_root);
            continue;
        }
        let candidate_digest = try_sha512(root_bytes)?;
        if ver == active_root.version {
            let _ = TufRootMetadata::from_mcj1_bytes_with_max_depth(
                root_bytes,
                policy.limits.max_nesting_depth,
            )?;
            if candidate_digest != pinned.root_sha512 {
                return Err(BundleError::TrustChainInvalid {
                    detail: "archive root at pinned version diverges from pinned digest",
                });
            }
            if !root_sigs.is_empty() {
                verify_role_threshold(
                    BundleRole::Root,
                    &active_root,
                    root_path,
                    root_bytes,
                    manifest.crypto_profile,
                    manifest.crypto_profile_epoch,
                    verified_selection,
                    policy.verified_profile_exceptions,
                    policy.expected_governance_trust_root,
                    root_sigs,
                    &mut used_sig_paths,
                    policy.verifier,
                )?;
                if let Some(prev_ver) = ver.checked_sub(1)
                    && let Some(prev_hist) = historical_roots.get(&prev_ver)
                {
                    verify_optional_historical_root_sigs(
                        &[prev_hist],
                        root_path,
                        root_bytes,
                        manifest.crypto_profile,
                        manifest.crypto_profile_epoch,
                        verified_selection,
                        policy.verified_profile_exceptions,
                        policy.expected_governance_trust_root,
                        root_sigs,
                        &mut used_sig_paths,
                        policy.verifier,
                    )?;
                }
            }
            active_root_bytes_opt = Some(root_bytes);
            active_root_digest = candidate_digest;
            continue;
        }
        let expected_next =
            active_root
                .version
                .checked_add(1)
                .ok_or(BundleError::MonotonicityViolation {
                    detail: "TUF root version overflow",
                })?;
        if ver != expected_next {
            return Err(BundleError::TrustChainInvalid {
                detail: "TUF root rotation skipped intermediate version",
            });
        }
        let next_root = TufRootMetadata::from_mcj1_bytes_with_max_depth(
            root_bytes,
            policy.limits.max_nesting_depth,
        )?;
        if next_root.artifact_class != manifest.artifact_class || next_root.version != ver {
            return Err(BundleError::TrustChainInvalid {
                detail: "rotated TUF root version or artifact_class mismatch",
            });
        }
        if next_root.revocation_epoch < active_root.revocation_epoch {
            return Err(BundleError::MonotonicityViolation {
                detail: "TUF root revocation_epoch regressed",
            });
        }
        // Standard TUF cross-signing: rotated root N+1 must satisfy BOTH root N and root N+1.
        verify_role_threshold(
            BundleRole::Root,
            &active_root,
            root_path,
            root_bytes,
            manifest.crypto_profile,
            manifest.crypto_profile_epoch,
            verified_selection,
            policy.verified_profile_exceptions,
            policy.expected_governance_trust_root,
            root_sigs,
            &mut used_sig_paths,
            policy.verifier,
        )?;
        verify_role_threshold(
            BundleRole::Root,
            &next_root,
            root_path,
            root_bytes,
            manifest.crypto_profile,
            manifest.crypto_profile_epoch,
            verified_selection,
            policy.verified_profile_exceptions,
            policy.expected_governance_trust_root,
            root_sigs,
            &mut used_sig_paths,
            policy.verifier,
        )?;

        if next_root.trust_floor_epoch < active_root.trust_floor_epoch {
            return Err(BundleError::MonotonicityViolation {
                detail: "TUF root trust_floor_epoch regressed",
            });
        }
        if next_root.trust_floor_epoch > active_root.trust_floor_epoch {
            let step_base = current_local_floor
                .clone()
                .unwrap_or_else(|| FloorCheckpoint {
                    tenant_id: policy.destination_tenant_id.clone(),
                    epoch: active_root.trust_floor_epoch,
                    state_digest: active_root_digest,
                });
            let candidate_cp = FloorCheckpoint {
                tenant_id: policy.destination_tenant_id.clone(),
                epoch: next_root.trust_floor_epoch,
                state_digest: candidate_digest,
            };
            // Evaluate single-hop successor monotonicity without pinning intermediate hops
            // against a final freshness anchor that lies ahead in the same recovery chain.
            let _admission = evaluate_trust_floor(Some(&step_base), None, &candidate_cp)?;
            current_local_floor = Some(candidate_cp);
        } else if let Some(local) = current_local_floor.as_mut()
            && local.epoch == next_root.trust_floor_epoch
        {
            // Equal-epoch cross-signed root rotation supersedes the active root digest at
            // the current epoch only after both old and new root thresholds have passed.
            local.state_digest = candidate_digest;
        }
        if let Some(anchor) = pinned.anchor_floor_checkpoint.as_ref()
            && next_root.trust_floor_epoch == anchor.epoch
            && candidate_digest == anchor.state_digest
        {
            saw_authenticated_anchor_epoch = true;
        }

        active_root = next_root;
        active_root_bytes_opt = Some(root_bytes);
        active_root_digest = candidate_digest;
    }

    let active_root_bytes = active_root_bytes_opt.ok_or(BundleError::MonotonicityViolation {
        detail: "archive contains TUF root older than pinned version",
    })?;

    check_expiry(
        active_root.expires_at_epoch_secs,
        policy.now_epoch_secs,
        policy.max_clock_skew_secs,
        "root",
    )?;

    // Verify final active root against current local and anchor trust-floor checkpoints even when
    // no rotation increased `trust_floor_epoch` inside this archive.
    if let Some(local) = current_local_floor.as_ref() {
        match active_root.trust_floor_epoch.cmp(&local.epoch) {
            core::cmp::Ordering::Less => {
                return Err(BundleError::TrustFloor(KernelError::TrustFloorDowngrade {
                    current: local.epoch,
                    candidate: active_root.trust_floor_epoch,
                }));
            }
            core::cmp::Ordering::Equal => {
                if active_root_digest != local.state_digest {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "active root digest diverges from local trust-floor checkpoint at same epoch",
                    });
                }
            }
            core::cmp::Ordering::Greater => {}
        }
    }
    if let Some(anchor) = pinned.anchor_floor_checkpoint.as_ref() {
        match active_root.trust_floor_epoch.cmp(&anchor.epoch) {
            core::cmp::Ordering::Less => {
                return Err(BundleError::TrustFloor(KernelError::AnchorEpochAhead {
                    anchor: anchor.epoch,
                    candidate: active_root.trust_floor_epoch,
                }));
            }
            core::cmp::Ordering::Equal => {
                if active_root_digest != anchor.state_digest {
                    return Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch));
                }
            }
            core::cmp::Ordering::Greater => {
                if anchor.epoch >= pinned.root.trust_floor_epoch && !saw_authenticated_anchor_epoch
                {
                    return Err(BundleError::TrustFloor(KernelError::AnchorDigestMismatch));
                }
            }
        }
    }

    // TUF chain verification: verify timestamp -> snapshot -> targets -> manifest/objects chain & strict sigs.
    let timestamp_sha512 = try_sha512(timestamp_bytes)?;
    let timestamp = TufTimestampMetadata::from_mcj1_bytes_with_max_depth(
        timestamp_bytes,
        policy.limits.max_nesting_depth,
    )?;
    verify_role_threshold(
        BundleRole::Timestamp,
        &active_root,
        "trust/timestamp.json",
        timestamp_bytes,
        manifest.crypto_profile,
        manifest.crypto_profile_epoch,
        verified_selection,
        policy.verified_profile_exceptions,
        policy.expected_governance_trust_root,
        sig_by_target
            .get(&(BundleRole::Timestamp, "trust/timestamp.json".to_owned()))
            .unwrap_or(&empty_role_sigs),
        &mut used_sig_paths,
        policy.verifier,
    )?;
    check_expiry(
        timestamp.expires_at_epoch_secs,
        policy.now_epoch_secs,
        policy.max_clock_skew_secs,
        "timestamp",
    )?;
    check_metadata_monotonicity_and_pinning(
        timestamp.version,
        timestamp_sha512,
        pinned.last_timestamp_version,
        pinned.last_timestamp_sha512,
        "pinned trust root missing digest for non-zero last_timestamp_version",
        "pinned trust root carries digest for zero last_timestamp_version",
        "TUF timestamp version rollback",
        "TUF timestamp equivocation: same version with divergent digest",
    )?;

    let snapshot_len =
        u64::try_from(snapshot_bytes.len()).map_err(|_| BundleError::DigestMismatch {
            path: "trust/snapshot.json".to_owned(),
        })?;
    let snapshot_sha256 = try_sha256(snapshot_bytes)?;
    let snapshot_sha512 = try_sha512(snapshot_bytes)?;
    if snapshot_len != timestamp.snapshot_size
        || snapshot_sha256 != timestamp.snapshot_sha256
        || snapshot_sha512 != timestamp.snapshot_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "trust/snapshot.json".to_owned(),
        });
    }
    let snapshot = TufSnapshotMetadata::from_mcj1_bytes_with_max_depth(
        snapshot_bytes,
        policy.limits.max_nesting_depth,
    )?;
    if snapshot.version != timestamp.snapshot_version {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF snapshot version disagrees with timestamp",
        });
    }
    verify_role_threshold(
        BundleRole::Snapshot,
        &active_root,
        "trust/snapshot.json",
        snapshot_bytes,
        manifest.crypto_profile,
        manifest.crypto_profile_epoch,
        verified_selection,
        policy.verified_profile_exceptions,
        policy.expected_governance_trust_root,
        sig_by_target
            .get(&(BundleRole::Snapshot, "trust/snapshot.json".to_owned()))
            .unwrap_or(&empty_role_sigs),
        &mut used_sig_paths,
        policy.verifier,
    )?;
    check_expiry(
        snapshot.expires_at_epoch_secs,
        policy.now_epoch_secs,
        policy.max_clock_skew_secs,
        "snapshot",
    )?;
    check_metadata_monotonicity_and_pinning(
        snapshot.version,
        snapshot_sha512,
        pinned.last_snapshot_version,
        pinned.last_snapshot_sha512,
        "pinned trust root missing digest for non-zero last_snapshot_version",
        "pinned trust root carries digest for zero last_snapshot_version",
        "TUF snapshot version rollback",
        "TUF snapshot equivocation: same version with divergent digest",
    )?;

    let targets_len =
        u64::try_from(targets_bytes.len()).map_err(|_| BundleError::DigestMismatch {
            path: "trust/targets.json".to_owned(),
        })?;
    let targets_sha256 = try_sha256(targets_bytes)?;
    let targets_sha512 = try_sha512(targets_bytes)?;
    if targets_len != snapshot.targets_size
        || targets_sha256 != snapshot.targets_sha256
        || targets_sha512 != snapshot.targets_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "trust/targets.json".to_owned(),
        });
    }
    let targets = TufTargetsMetadata::from_mcj1_bytes_with_max_depth(
        targets_bytes,
        policy.limits.max_nesting_depth,
    )?;
    if targets.version != snapshot.targets_version {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF targets version disagrees with snapshot",
        });
    }
    verify_role_threshold(
        BundleRole::Targets,
        &active_root,
        "trust/targets.json",
        targets_bytes,
        manifest.crypto_profile,
        manifest.crypto_profile_epoch,
        verified_selection,
        policy.verified_profile_exceptions,
        policy.expected_governance_trust_root,
        sig_by_target
            .get(&(BundleRole::Targets, "trust/targets.json".to_owned()))
            .unwrap_or(&empty_role_sigs),
        &mut used_sig_paths,
        policy.verifier,
    )?;
    check_expiry(
        targets.expires_at_epoch_secs,
        policy.now_epoch_secs,
        policy.max_clock_skew_secs,
        "targets",
    )?;
    check_metadata_monotonicity_and_pinning(
        targets.version,
        targets_sha512,
        pinned.last_targets_version,
        pinned.last_targets_sha512,
        "pinned trust root missing digest for non-zero last_targets_version",
        "pinned trust root carries digest for zero last_targets_version",
        "TUF targets version rollback",
        "TUF targets equivocation: same version with divergent digest",
    )?;

    // Bind manifest.json to snapshot, targets, and detached manifest role signatures.
    let manifest_len =
        u64::try_from(manifest_bytes.len()).map_err(|_| BundleError::DigestMismatch {
            path: "manifest.json".to_owned(),
        })?;
    if manifest_len != snapshot.manifest_size
        || manifest_sha256 != snapshot.manifest_sha256
        || manifest_sha512 != snapshot.manifest_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "manifest.json".to_owned(),
        });
    }
    let Some(target_manifest) = targets.targets.get("manifest.json") else {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF targets missing manifest.json commitment",
        });
    };
    if target_manifest.size != manifest_len
        || target_manifest.sha256 != manifest_sha256
        || target_manifest.sha512 != manifest_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "manifest.json".to_owned(),
        });
    }
    verify_role_threshold(
        BundleRole::Manifest,
        &active_root,
        "manifest.json",
        manifest_bytes,
        manifest.crypto_profile,
        manifest.crypto_profile_epoch,
        verified_selection,
        policy.verified_profile_exceptions,
        policy.expected_governance_trust_root,
        sig_by_target
            .get(&(BundleRole::Manifest, "manifest.json".to_owned()))
            .unwrap_or(&empty_role_sigs),
        &mut used_sig_paths,
        policy.verifier,
    )?;

    // Exact bijection between TUF targets (excluding manifest.json) and archive objects/*,
    // reusing lengths and dual digests cached during manifest verification.
    for (obj_path, cached_digest) in &verified_object_targets {
        let Some(t_digest) = targets.targets.get(obj_path) else {
            return Err(BundleError::UndeclaredEntry {
                path: BundleError::sanitize(obj_path),
            });
        };
        if t_digest != cached_digest {
            return Err(BundleError::DigestMismatch {
                path: BundleError::sanitize(obj_path),
            });
        }
    }
    for t_path in targets.targets.keys() {
        if t_path != "manifest.json" && !verified_object_targets.contains_key(t_path) {
            return Err(BundleError::MissingEntry {
                path: BundleError::sanitize(t_path),
            });
        }
    }

    // Refuse any stray, unverified, or orphan signature files inside signatures/*.
    for sig_path in all_sig_bytes.keys() {
        if !used_sig_paths.contains(sig_path) {
            return Err(BundleError::UndeclaredEntry {
                path: BundleError::sanitize(sig_path),
            });
        }
    }

    // Tenant binding (or signed provenance-preserving adoption with zero execution
    // authority) + protected payload stop-gate enforcement.
    let provenance = if manifest.tenant_id == policy.destination_tenant_id {
        TenantProvenance::Native {
            tenant_id: policy.destination_tenant_id.clone(),
        }
    } else {
        let adoption = policy
            .adoption
            .as_ref()
            .ok_or(BundleError::TenantBindingViolation)?;
        if adoption.source_tenant_id != manifest.tenant_id
            || adoption.destination_tenant_id != policy.destination_tenant_id
            || adoption.adopted_bundle_id != manifest.bundle_id
            || adoption.grant_execution_authority
            || !adoption.preserve_provenance
        {
            return Err(BundleError::TenantBindingViolation);
        }
        if !is_valid_key_id(&adoption.authority_key_id) {
            return Err(BundleError::TenantBindingViolation);
        }
        let authority_keys = policy
            .adoption_authority_keys
            .get(&adoption.authority_key_id)
            .ok_or(BundleError::TenantBindingViolation)?;
        if authority_keys.key_id != adoption.authority_key_id {
            return Err(BundleError::TenantBindingViolation);
        }
        let expected_subject = encode_adoption_signing_subject(
            &adoption.source_tenant_id,
            &adoption.destination_tenant_id,
            &adoption.adopted_bundle_id,
            &manifest_sha512,
        )?;
        if adoption.signature_envelope.canonical_subject != expected_subject {
            return Err(BundleError::TenantBindingViolation);
        }
        let adoption_exception = bind_verified_exception(
            adoption.exception_ref,
            policy.verified_profile_exceptions,
            VerifiedProfileException::digest,
        )?;
        let _decision = verify_cosignature_envelope_with_policy(
            &adoption.signature_envelope,
            manifest.crypto_profile,
            SignatureDomain::TenantAuthorization,
            authority_keys.suite,
            manifest.crypto_profile_epoch,
            verified_selection,
            adoption_exception,
            policy.expected_governance_trust_root,
            adoption.assurance_label,
            &authority_keys.components,
            policy.verifier,
        )?;
        TenantProvenance::Adopted {
            source_tenant_id: adoption.source_tenant_id.clone(),
            destination_tenant_id: adoption.destination_tenant_id.clone(),
            authority_key_id: adoption.authority_key_id.clone(),
        }
    };

    if manifest.payload_class.is_protected() {
        let stop_gate = ProductionHqcStopGate::new();
        match stop_gate.availability() {
            SuiteAvailability::Unavailable(lim) => {
                return Err(BundleError::CustodyProtection(
                    ProtectedSealError::StopGate(lim),
                ));
            }
            SuiteAvailability::Available => {}
        }
    }

    // Evidence validation: validate every embedded evidence record via munio-evidence.
    if !evidence_paths.is_empty() {
        let ev_verifier = policy
            .evidence_verifier
            .ok_or(BundleError::EvidenceValidation {
                detail: "evidence verifier required for embedded evidence records",
            })?;
        for ev_path in &evidence_paths {
            let Some((_, _, ev_bytes)) = object_entries.get(*ev_path) else {
                return Err(BundleError::MissingEntry {
                    path: BundleError::sanitize(ev_path),
                });
            };
            let authenticated =
                verify_evidence_authenticated(ev_bytes, ev_verifier).map_err(|_| {
                    BundleError::EvidenceValidation {
                        detail: "embedded evidence record failed schema or signature verification",
                    }
                })?;
            if authenticated.evidence().tenant_id() != manifest.tenant_id.as_str() {
                return Err(BundleError::TenantBindingViolation);
            }
        }
    }

    // Atomic staging: storage-neutral stage -> fsync -> commit (only after all checks pass).
    let staged_objects: BTreeMap<String, &[u8]> = object_entries
        .into_iter()
        .map(|(path, (_, _, bytes))| (path, bytes))
        .collect();
    let mut staged_verified_roots: BTreeMap<u64, &[u8]> = BTreeMap::new();
    let mut staged_unverified_pre_pin_roots: BTreeMap<u64, &[u8]> = BTreeMap::new();
    for (&ver, &(_, bytes)) in &trust_roots {
        if ver < pinned.root.version {
            staged_unverified_pre_pin_roots.insert(ver, bytes);
        } else {
            staged_verified_roots.insert(ver, bytes);
        }
    }
    let archive_sha512 = try_sha512(archive_bytes)?;
    let payload = StagedBundlePayload {
        manifest: manifest.clone(),
        manifest_bytes,
        manifest_sha512,
        pinned_root: pinned.root.clone(),
        pinned_root_sha512: pinned.root_sha512,
        active_root: active_root.clone(),
        active_root_bytes,
        active_root_sha512: active_root_digest,
        trust_roots: staged_verified_roots,
        unverified_pre_pin_roots: staged_unverified_pre_pin_roots,
        timestamp_bytes,
        snapshot_bytes,
        targets_bytes,
        objects: staged_objects,
        signatures: all_sig_bytes,
        archive_bytes,
        archive_sha512,
        provenance: provenance.clone(),
    };
    let token = sink
        .stage_bundle(&payload)
        .map_err(|detail| BundleError::StagingFailed { detail })?;
    if let Err(detail) = sink.fsync_staged(&token) {
        sink.abort_staged(token);
        return Err(BundleError::StagingFailed { detail });
    }
    if let Err((detail, token)) = sink.commit_staged(token) {
        sink.abort_staged(token);
        return Err(BundleError::StagingFailed { detail });
    }

    let final_floor_checkpoint = FloorCheckpoint {
        tenant_id: policy.destination_tenant_id.clone(),
        epoch: active_root.trust_floor_epoch,
        state_digest: active_root_digest,
    };
    let verified_evidence_count = evidence_paths.len();
    Ok(VerifiedImportPlanInput {
        manifest,
        manifest_sha512,
        active_root,
        active_root_sha512: active_root_digest,
        final_floor_checkpoint,
        timestamp_version: timestamp.version,
        timestamp_sha512,
        snapshot_version: snapshot.version,
        snapshot_sha512,
        targets_version: targets.version,
        targets_sha512,
        provenance,
        verified_object_digests,
        verified_evidence_count,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use munio_contracts::digest::Sha512Digest;
    use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
    use munio_crypto::registry::{CryptoProfile, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::TrustedComponentKey;

    use super::{bind_verified_exception, bind_verified_selection, verify_role_threshold};
    use crate::error::BundleError;
    use crate::manifest::{
        ArtifactClass, BundleRole, DetachedSignatureFile, MNB1_SCHEMA_VERSION, TufKeySpec,
        TufRoleSpec, TufRootMetadata,
    };

    struct RejectAllVerifier;
    impl SignatureVerifier for RejectAllVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            false
        }
    }

    #[test]
    fn verify_role_threshold_rejects_individual_role_or_key_id_mismatch() -> Result<(), DigestError>
    {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let components: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: format!("k1-c{idx}"),
                public_key: vec![1u8; 32],
            })
            .collect();
        let mut keys = BTreeMap::new();
        keys.insert("ts-k1".to_owned(), TufKeySpec { suite, components });
        let mut roles = BTreeMap::new();
        for role in BundleRole::ALL {
            roles.insert(
                role,
                TufRoleSpec {
                    threshold: 1,
                    key_ids: vec!["ts-k1".to_owned()],
                },
            );
        }
        let root = TufRootMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            artifact_class: ArtifactClass::PolicyBundle,
            expires_at_epoch_secs: 2_000_000_000,
            trust_floor_epoch: 1,
            revocation_epoch: 1,
            keys,
            roles,
            critical_extensions: Vec::new(),
        };
        let subject = b"{}";
        let base_sig = DetachedSignatureFile {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            role: BundleRole::Timestamp,
            key_id: "ts-k1".to_owned(),
            target_path: "trust/timestamp.json".to_owned(),
            suite,
            domain: BundleRole::Timestamp.expected_domain(),
            subject_sha256: try_sha256(subject)?,
            subject_sha512: try_sha512(subject)?,
            components: Vec::new(),
            exception_ref: None,
            assurance_label: None,
            critical_extensions: Vec::new(),
        };

        // Case 1: role mismatch only (key_id matches map key).
        let mut wrong_role = base_sig.clone();
        wrong_role.role = BundleRole::Snapshot;
        let mut role_sigs = BTreeMap::new();
        role_sigs.insert(
            "ts-k1".to_owned(),
            (wrong_role, "signatures/timestamp/ts-k1.json".to_owned()),
        );
        let mut used = BTreeSet::new();
        assert_eq!(
            verify_role_threshold(
                BundleRole::Timestamp,
                &root,
                "trust/timestamp.json",
                subject,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                &[],
                None,
                &role_sigs,
                &mut used,
                &RejectAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "detached signature path/metadata mismatch",
            })
        );

        // Case 2: key_id mismatch only (role matches).
        let mut wrong_key = base_sig;
        wrong_key.key_id = "ts-k2".to_owned();
        let mut key_sigs = BTreeMap::new();
        key_sigs.insert(
            "ts-k1".to_owned(),
            (wrong_key, "signatures/timestamp/ts-k1.json".to_owned()),
        );
        let mut used2 = BTreeSet::new();
        assert_eq!(
            verify_role_threshold(
                BundleRole::Timestamp,
                &root,
                "trust/timestamp.json",
                subject,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                &[],
                None,
                &key_sigs,
                &mut used2,
                &RejectAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "detached signature path/metadata mismatch",
            })
        );
        Ok(())
    }

    struct AcceptAllVerifier;
    impl SignatureVerifier for AcceptAllVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            true
        }
    }

    #[test]
    fn verify_role_threshold_rejects_aliased_cryptographic_key_identity_bypass()
    -> Result<(), DigestError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let shared_components: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: format!("alias-a-c{idx}"),
                public_key: vec![0x42u8.wrapping_add(idx as u8); 32],
            })
            .collect();
        let aliased_components: Vec<TrustedComponentKey> = shared_components
            .iter()
            .enumerate()
            .map(|(idx, comp)| TrustedComponentKey {
                algorithm: comp.algorithm.clone(),
                key_id: format!("alias-b-c{idx}"),
                public_key: comp.public_key.clone(),
            })
            .collect();

        let mut keys = BTreeMap::new();
        keys.insert(
            "ts-alias-a".to_owned(),
            TufKeySpec {
                suite,
                components: shared_components,
            },
        );
        keys.insert(
            "ts-alias-b".to_owned(),
            TufKeySpec {
                suite,
                components: aliased_components,
            },
        );
        let mut roles = BTreeMap::new();
        for role in BundleRole::ALL {
            roles.insert(
                role,
                TufRoleSpec {
                    threshold: if role == BundleRole::Timestamp { 2 } else { 1 },
                    key_ids: vec!["ts-alias-a".to_owned(), "ts-alias-b".to_owned()],
                },
            );
        }
        // Construct unvalidated root directly to prove defense-in-depth inside verify_role_threshold.
        let root = TufRootMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version: 1,
            artifact_class: ArtifactClass::PolicyBundle,
            expires_at_epoch_secs: 2_000_000_000,
            trust_floor_epoch: 1,
            revocation_epoch: 1,
            keys,
            roles,
            critical_extensions: Vec::new(),
        };
        let subject = b"{}";
        let sig_components: Vec<munio_crypto::verify::ComponentSignature> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_crypto::verify::ComponentSignature {
                algorithm: alg.to_owned(),
                key_id: format!("alias-a-c{idx}"),
                signature: vec![0x99u8; 64],
            })
            .collect();
        let sig_components_b: Vec<munio_crypto::verify::ComponentSignature> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_crypto::verify::ComponentSignature {
                algorithm: alg.to_owned(),
                key_id: format!("alias-b-c{idx}"),
                signature: vec![0x99u8; 64],
            })
            .collect();

        let mut role_sigs = BTreeMap::new();
        role_sigs.insert(
            "ts-alias-a".to_owned(),
            (
                DetachedSignatureFile {
                    schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                    role: BundleRole::Timestamp,
                    key_id: "ts-alias-a".to_owned(),
                    target_path: "trust/timestamp.json".to_owned(),
                    suite,
                    domain: BundleRole::Timestamp.expected_domain(),
                    subject_sha256: try_sha256(subject)?,
                    subject_sha512: try_sha512(subject)?,
                    components: sig_components,
                    exception_ref: None,
                    assurance_label: None,
                    critical_extensions: Vec::new(),
                },
                "signatures/timestamp/ts-alias-a.json".to_owned(),
            ),
        );
        role_sigs.insert(
            "ts-alias-b".to_owned(),
            (
                DetachedSignatureFile {
                    schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                    role: BundleRole::Timestamp,
                    key_id: "ts-alias-b".to_owned(),
                    target_path: "trust/timestamp.json".to_owned(),
                    suite,
                    domain: BundleRole::Timestamp.expected_domain(),
                    subject_sha256: try_sha256(subject)?,
                    subject_sha512: try_sha512(subject)?,
                    components: sig_components_b,
                    exception_ref: None,
                    assurance_label: None,
                    critical_extensions: Vec::new(),
                },
                "signatures/timestamp/ts-alias-b.json".to_owned(),
            ),
        );
        let mut used = BTreeSet::new();
        assert_eq!(
            verify_role_threshold(
                BundleRole::Timestamp,
                &root,
                "trust/timestamp.json",
                subject,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                &[],
                None,
                &role_sigs,
                &mut used,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "duplicate cryptographic signer key identity for TUF role",
            })
        );
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TestDigestWitness {
        id: u8,
        digest: Sha512Digest,
    }

    impl TestDigestWitness {
        const fn digest(&self) -> &Sha512Digest {
            &self.digest
        }
    }

    #[test]
    fn bind_verified_selection_enforces_exact_digest_bijection() -> Result<(), DigestError> {
        let d1 = try_sha512(b"selection-1")?;
        let d2 = try_sha512(b"selection-2")?;
        let w1 = TestDigestWitness { id: 1, digest: d1 };

        assert_eq!(
            bind_verified_selection::<TestDigestWitness>(None, None, TestDigestWitness::digest),
            Ok(None)
        );
        assert_eq!(
            bind_verified_selection(Some(d1), Some(&w1), TestDigestWitness::digest),
            Ok(Some(&w1))
        );
        assert_eq!(
            bind_verified_selection::<TestDigestWitness>(Some(d1), None, TestDigestWitness::digest),
            Err(BundleError::TrustChainInvalid {
                detail: "manifest crypto_selection_ref disagrees with verified profile selection",
            })
        );
        assert_eq!(
            bind_verified_selection(None, Some(&w1), TestDigestWitness::digest),
            Err(BundleError::TrustChainInvalid {
                detail: "manifest crypto_selection_ref disagrees with verified profile selection",
            })
        );
        assert_eq!(
            bind_verified_selection(Some(d2), Some(&w1), TestDigestWitness::digest),
            Err(BundleError::TrustChainInvalid {
                detail: "manifest crypto_selection_ref disagrees with verified profile selection",
            })
        );
        Ok(())
    }

    #[test]
    fn bind_verified_exception_matches_exact_digest_and_fails_closed_when_missing()
    -> Result<(), DigestError> {
        let d1 = try_sha512(b"exception-1")?;
        let d2 = try_sha512(b"exception-2")?;
        let d3 = try_sha512(b"exception-missing")?;
        let witnesses = [
            TestDigestWitness { id: 1, digest: d1 },
            TestDigestWitness { id: 2, digest: d2 },
        ];

        assert_eq!(
            bind_verified_exception(None, &witnesses, TestDigestWitness::digest),
            Ok(None)
        );
        assert_eq!(
            bind_verified_exception(Some(d2), &witnesses, TestDigestWitness::digest),
            Ok(Some(&witnesses[1]))
        );
        assert_eq!(
            bind_verified_exception(Some(d3), &witnesses, TestDigestWitness::digest),
            Err(BundleError::TrustChainInvalid {
                detail: "signature exception_ref missing matching verified profile exception",
            })
        );
        assert_eq!(
            bind_verified_exception::<TestDigestWitness>(Some(d1), &[], TestDigestWitness::digest),
            Err(BundleError::TrustChainInvalid {
                detail: "signature exception_ref missing matching verified profile exception",
            })
        );
        Ok(())
    }
}
