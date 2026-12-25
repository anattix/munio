//! Deterministic `MNB-1` bundle exporter, custody-signed detached signature builder, and
//! lossless MCJ-1 + raw-byte round-trip comparator.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::JsonValue;
use munio_contracts::protection::PayloadClass;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite, SuiteAvailability,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{CoSignatureEnvelope, encode_signature_preimage, signature_context};
use munio_custody::protection::{
    ProductionHqcStopGate, ProtectedEnvelopeBackend, ProtectedSealError,
};
use munio_custody::sign::{SignatureSigner, SigningComponentKey, sign_cosignature_envelope};

use crate::error::BundleError;
use crate::import::StagedBundlePayload;
use crate::limits::BundleLimits;
use crate::manifest::{
    ArtifactClass, BundleManifest, BundleRole, CryptoKeyIdentity, DetachedSignatureFile,
    EntryContentKind, EntryPathClass, MNB1_BUNDLE_FORMAT, MNB1_SCHEMA_VERSION, ManifestEntry,
    ObjectDigestAlgorithm, TargetFileDigest, TufKeySpec, TufRootMetadata, TufSnapshotMetadata,
    TufTargetsMetadata, TufTimestampMetadata, classify_entry_path,
};
use crate::ustar::{read_mnb1_archive_borrowed, write_mnb1_archive};

/// Content-addressed payload object to include in an exported `MNB-1` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportObject {
    /// Digest algorithm naming `objects/<algorithm>/<hex>`.
    pub algorithm: ObjectDigestAlgorithm,
    /// Semantic content kind (`Object`, `EvidenceRecord`, or `SealedEnvelope`).
    pub content_kind: EntryContentKind,
    /// Exact raw payload bytes.
    pub data: Vec<u8>,
    /// Optional forward-compatible non-critical fields stored on this manifest entry.
    pub extra_fields: BTreeMap<String, JsonValue>,
}

/// Custody signing key-set bound to a single TUF/bundle role during export.
#[derive(Debug)]
pub struct RoleSigningKey {
    /// Target signing role.
    pub role: BundleRole,
    /// Logical key identifier matching the active TUF root.
    pub key_id: String,
    /// Registered composite signature suite.
    pub suite: SignatureSuite,
    /// Ordered private component keys matching `suite.component_algorithms()`.
    pub signing_keys: Vec<SigningComponentKey>,
    /// Optional signed exception reference for reduced-diversity suites.
    pub exception_ref: Option<Sha512Digest>,
    /// Optional explicit assurance label recorded on detached signatures.
    pub assurance_label: Option<AssuranceLabel>,
}

/// Parameters for deterministic `MNB-1` bundle export.
pub struct ExportRequest<'a> {
    /// Logical bundle identifier.
    pub bundle_id: String,
    /// Functional artifact class.
    pub artifact_class: ArtifactClass,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Creation timestamp (Unix epoch seconds, `>= 1`).
    pub created_at_epoch_secs: u64,
    /// Cryptographic profile governing signature suites.
    pub crypto_profile: CryptoProfile,
    /// Cryptographic profile epoch (`0` at genesis).
    pub crypto_profile_epoch: u64,
    /// Optional profile-selection reference (forbidden for implicit hybrid genesis, required for
    /// non-genesis epochs or non-default profiles).
    pub crypto_selection_ref: Option<Sha512Digest>,
    /// Payload protection class (`Unprotected` in current production until HQC-3 admission).
    pub payload_class: PayloadClass,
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
    /// Payload objects to embed under `objects/<algorithm>/<hex>`.
    pub objects: Vec<ExportObject>,
    /// Optional forward-compatible non-critical top-level manifest fields.
    pub manifest_extra_fields: BTreeMap<String, JsonValue>,
    /// Archive and manifest bounds enforced during export.
    pub limits: BundleLimits,
    /// Role signing keys used to produce detached signatures.
    pub role_signers: &'a [RoleSigningKey],
    /// Pure-Rust custody signature signer.
    pub signer: &'a dyn SignatureSigner,
    /// Pure-Rust signature verifier used to verify every generated detached signature against the
    /// authorized TUF root public keys before returning the archive.
    pub verifier: &'a dyn SignatureVerifier,
}

/// Owned committed bundle snapshot captured by a [`crate::import::BundleImportSink`] from an
/// already-authenticated [`StagedBundlePayload`], sufficient to deterministically re-serialize the
/// exact `MNB-1` archive without signing keys or the original [`ExportRequest`].
///
/// # Security boundary
///
/// A `CommittedBundleRecord` is a storage snapshot of a bundle that was previously authenticated
/// during [`crate::import::verify_and_import_bundle`]. Re-exporting via
/// [`reexport_committed_bundle`] validates structural integrity (limits, canonical MCJ-1 schemas,
/// content-addressed object digests, TUF commitment graph, and detached signature metadata
/// bindings) but performs **no** cryptographic signature verification. Any consumer receiving the
/// re-exported archive must authenticate it through [`crate::import::verify_and_import_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedBundleRecord {
    /// Exact canonical `manifest.json` bytes.
    pub manifest_bytes: Vec<u8>,
    /// SHA-512 digest of `manifest_bytes`.
    pub manifest_sha512: Sha512Digest,
    /// Authenticated out-of-band pinned TUF root metadata recorded at import time.
    ///
    /// Stored strictly outside archive entries and never serialized into the archive by
    /// [`reexport_committed_bundle`]. Used to validate the boundary between
    /// [`Self::unverified_pre_pin_roots`] and [`Self::trust_roots`] and to authorize prior-root
    /// signatures when the archive omits the pinned root entry and begins at
    /// `pinned_root.version + 1`.
    pub pinned_root: TufRootMetadata,
    /// Exact SHA-512 digest of the canonical MCJ-1 bytes of [`Self::pinned_root`].
    pub pinned_root_sha512: Sha512Digest,
    /// Verified TUF root chain (`trust/root/<version>.json`) starting at either
    /// `pinned_root.version` or `pinned_root.version + 1` (omitted-pin rotation), keyed by version.
    ///
    /// Pre-pin archival roots never enter this map; they are stored separately in
    /// [`Self::unverified_pre_pin_roots`].
    pub trust_roots: BTreeMap<u64, Vec<u8>>,
    /// Explicitly unverified pre-pin archival TUF roots (`trust/root/<version>.json` with
    /// `version < pinned_root.version`), retained strictly for lossless byte-identical re-export.
    ///
    /// Never treat entries in this map as authenticated trust roots.
    pub unverified_pre_pin_roots: BTreeMap<u64, Vec<u8>>,
    /// Exact canonical `trust/timestamp.json` bytes.
    pub timestamp_bytes: Vec<u8>,
    /// Exact canonical `trust/snapshot.json` bytes.
    pub snapshot_bytes: Vec<u8>,
    /// Exact canonical `trust/targets.json` bytes.
    pub targets_bytes: Vec<u8>,
    /// Content-addressed objects keyed by canonical archive path (`objects/<alg>/<hex>`).
    pub objects: BTreeMap<String, Vec<u8>>,
    /// Detached signature files keyed by canonical archive path (`signatures/...`).
    pub signatures: BTreeMap<String, Vec<u8>>,
}

impl CommittedBundleRecord {
    /// Capture an owned committed record from a verified [`StagedBundlePayload`].
    #[must_use]
    pub fn from_staged_payload(payload: &StagedBundlePayload<'_>) -> Self {
        Self {
            manifest_bytes: payload.manifest_bytes.to_vec(),
            manifest_sha512: payload.manifest_sha512,
            pinned_root: payload.pinned_root.clone(),
            pinned_root_sha512: payload.pinned_root_sha512,
            trust_roots: payload
                .trust_roots
                .iter()
                .map(|(&ver, &bytes)| (ver, bytes.to_vec()))
                .collect(),
            unverified_pre_pin_roots: payload
                .unverified_pre_pin_roots
                .iter()
                .map(|(&ver, &bytes)| (ver, bytes.to_vec()))
                .collect(),
            timestamp_bytes: payload.timestamp_bytes.to_vec(),
            snapshot_bytes: payload.snapshot_bytes.to_vec(),
            targets_bytes: payload.targets_bytes.to_vec(),
            objects: payload
                .objects
                .iter()
                .map(|(path, &bytes)| (path.clone(), bytes.to_vec()))
                .collect(),
            signatures: payload
                .signatures
                .iter()
                .map(|(path, &bytes)| (path.clone(), bytes.to_vec()))
                .collect(),
        }
    }
}

/// Output of [`export_bundle`] or [`reexport_committed_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedBundle {
    /// Deterministic `MNB-1` POSIX ustar archive bytes.
    pub archive_bytes: Vec<u8>,
    /// Canonical `manifest.json` bytes embedded in the archive.
    pub manifest_bytes: Vec<u8>,
    /// SHA-512 digest of `manifest_bytes`.
    pub manifest_sha512: Sha512Digest,
    /// SHA-512 digest of `archive_bytes`.
    pub archive_sha512: Sha512Digest,
}

/// Result of lossless round-trip comparison between two `MNB-1` archives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundTripReport {
    /// `true` when the two archives are bit-for-bit identical byte streams.
    pub archive_bytes_identical: bool,
    /// Number of verified content-addressed objects compared byte-for-byte.
    pub object_count: usize,
    /// SHA-512 digest of canonical `manifest.json`.
    pub manifest_sha512: Sha512Digest,
    /// SHA-512 digest of the re-exported archive.
    pub reexported_archive_sha512: Sha512Digest,
}

fn verify_exported_envelope_against_spec(
    domain: SignatureDomain,
    suite: SignatureSuite,
    subject_bytes: &[u8],
    env: &CoSignatureEnvelope,
    spec: &TufKeySpec,
    verifier: &dyn SignatureVerifier,
) -> Result<(), BundleError> {
    if env.domain != domain || env.suite != suite || spec.suite != suite {
        return Err(BundleError::TrustChainInvalid {
            detail: "exported signature envelope domain or suite disagrees with TUF root key specification",
        });
    }
    if env.components.len() != spec.components.len() {
        return Err(BundleError::TrustChainInvalid {
            detail: "exported signature component count disagrees with TUF root key specification",
        });
    }
    for (comp, trusted) in env.components.iter().zip(spec.components.iter()) {
        if comp.algorithm != trusted.algorithm || comp.key_id != trusted.key_id {
            return Err(BundleError::TrustChainInvalid {
                detail: "exported signature component algorithm or key_id disagrees with TUF root key specification",
            });
        }
        let preimage = encode_signature_preimage(domain, suite, &trusted.algorithm, subject_bytes)
            .map_err(|_| BundleError::TrustChainInvalid {
                detail: "exported signature preimage encoding failed",
            })?;
        let context = signature_context(domain, &trusted.algorithm).map_err(|_| {
            BundleError::TrustChainInvalid {
                detail: "exported signature context resolution failed",
            }
        })?;
        if !verifier.verify_component(
            &trusted.algorithm,
            &trusted.public_key,
            &preimage,
            context,
            &comp.signature,
        ) {
            return Err(BundleError::TrustChainInvalid {
                detail: "exported signature failed verification against TUF root public key",
            });
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Explicit root key specs and verifier ensure every exported signature is checked against authorized public keys"
)]
fn sign_target(
    key: &RoleSigningKey,
    sig_path: String,
    target_path: &str,
    subject_bytes: &[u8],
    specs: &[&TufKeySpec],
    max_nesting_depth: usize,
    signer: &dyn SignatureSigner,
    verifier: &dyn SignatureVerifier,
) -> Result<(String, Vec<u8>), BundleError> {
    let domain = key.role.expected_domain();
    let env =
        sign_cosignature_envelope(domain, key.suite, subject_bytes, &key.signing_keys, signer)?;
    for spec in specs {
        verify_exported_envelope_against_spec(
            domain,
            key.suite,
            subject_bytes,
            &env,
            spec,
            verifier,
        )?;
    }
    let sig_file = DetachedSignatureFile {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        role: key.role,
        key_id: key.key_id.clone(),
        target_path: target_path.to_owned(),
        domain,
        suite: key.suite,
        subject_sha256: env.subject_sha256,
        subject_sha512: env.subject_sha512,
        components: env.components,
        exception_ref: key.exception_ref,
        assurance_label: key.assurance_label,
        critical_extensions: Vec::new(),
    };
    let sig_bytes = sig_file.to_mcj1_bytes_with_max_depth(max_nesting_depth)?;
    Ok((sig_path, sig_bytes))
}

fn insert_signed_detached_entry(
    key: &RoleSigningKey,
    sig_path: String,
    target_path: &str,
    subject_bytes: &[u8],
    specs: &[&TufKeySpec],
    req: &ExportRequest<'_>,
    archive_map: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), BundleError> {
    let (sig_path, sig_bytes) = sign_target(
        key,
        sig_path,
        target_path,
        subject_bytes,
        specs,
        req.limits.max_nesting_depth,
        req.signer,
        req.verifier,
    )?;
    let sig_size = len_u64(sig_bytes.len(), "signature_file_bytes")?;
    if sig_size > req.limits.max_signature_file_bytes {
        return Err(BundleError::SizeLimit {
            dimension: "signature_file_bytes",
        });
    }
    archive_map.insert(sig_path, sig_bytes);
    Ok(())
}

fn role_threshold(root: &TufRootMetadata, role: BundleRole) -> Result<usize, BundleError> {
    root.roles
        .get(&role)
        .map(|spec| spec.threshold)
        .ok_or(BundleError::TrustChainInvalid {
            detail: "TUF root missing required role definition",
        })
}

fn authorized_key_spec_for_role<'a>(
    root: &'a TufRootMetadata,
    role: BundleRole,
    key_id: &str,
) -> Option<&'a TufKeySpec> {
    let role_spec = root.roles.get(&role)?;
    if !role_spec.key_ids.iter().any(|kid| kid == key_id) {
        return None;
    }
    root.keys.get(key_id)
}

fn validate_signer_matches_spec(
    key: &RoleSigningKey,
    spec: &TufKeySpec,
) -> Result<(), BundleError> {
    if key.suite != spec.suite {
        return Err(BundleError::TrustChainInvalid {
            detail: "export signer suite disagrees with TUF root key specification",
        });
    }
    if key.signing_keys.len() != spec.components.len()
        || key
            .signing_keys
            .iter()
            .zip(spec.components.iter())
            .any(|(sk, tk)| sk.algorithm != tk.algorithm || sk.key_id != tk.key_id)
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "export signer components disagree with TUF root key specification",
        });
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PlannedTarget {
    RootHop(usize),
    Timestamp,
    Snapshot,
    Targets,
    Manifest,
}

struct PlannedSignature<'a> {
    key: &'a RoleSigningKey,
    target: PlannedTarget,
    specs: Vec<&'a TufKeySpec>,
}

fn validate_and_plan_export_signatures<'a>(
    root_chain: &'a [TufRootMetadata],
    role_signers: &'a [RoleSigningKey],
) -> Result<Vec<PlannedSignature<'a>>, BundleError> {
    let active_root = root_chain.last().ok_or(BundleError::TrustChainInvalid {
        detail: "missing active root in export root chain",
    })?;

    let mut seen_role_signers: BTreeSet<(BundleRole, &str)> = BTreeSet::new();
    let mut non_root_identities: BTreeMap<BundleRole, BTreeSet<CryptoKeyIdentity>> =
        BTreeMap::new();
    let mut hop_current_identities: Vec<BTreeSet<CryptoKeyIdentity>> =
        vec![BTreeSet::new(); root_chain.len()];
    let mut hop_prev_identities: Vec<BTreeSet<CryptoKeyIdentity>> =
        vec![BTreeSet::new(); root_chain.len()];
    let mut planned: Vec<PlannedSignature<'a>> = Vec::with_capacity(role_signers.len());

    for key in role_signers {
        if !seen_role_signers.insert((key.role, key.key_id.as_str())) {
            return Err(BundleError::SchemaViolation {
                detail: "duplicate role signer key_id in export request",
            });
        }
        let non_root_target = match key.role {
            BundleRole::Timestamp => Some(PlannedTarget::Timestamp),
            BundleRole::Snapshot => Some(PlannedTarget::Snapshot),
            BundleRole::Targets => Some(PlannedTarget::Targets),
            BundleRole::Manifest => Some(PlannedTarget::Manifest),
            BundleRole::Root => None,
        };
        if let Some(target) = non_root_target {
            let Some(spec) = authorized_key_spec_for_role(active_root, key.role, &key.key_id)
            else {
                return Err(BundleError::TrustChainInvalid {
                    detail: "export signer key_id is not authorized for role in active TUF root",
                });
            };
            validate_signer_matches_spec(key, spec)?;
            non_root_identities
                .entry(key.role)
                .or_default()
                .insert(spec.crypto_identity());
            planned.push(PlannedSignature {
                key,
                target,
                specs: vec![spec],
            });
            continue;
        }

        let mut matched_any_hop = false;
        for (idx, root_meta) in root_chain.iter().enumerate() {
            let cur_spec = authorized_key_spec_for_role(root_meta, BundleRole::Root, &key.key_id);
            let prev_spec = if idx > 0 {
                authorized_key_spec_for_role(&root_chain[idx - 1], BundleRole::Root, &key.key_id)
            } else {
                None
            };
            if cur_spec.is_none() && prev_spec.is_none() {
                continue;
            }
            let mut hop_specs = Vec::with_capacity(2);
            if let Some(spec) = cur_spec {
                validate_signer_matches_spec(key, spec)?;
                hop_current_identities[idx].insert(spec.crypto_identity());
                hop_specs.push(spec);
            }
            if let Some(spec) = prev_spec {
                validate_signer_matches_spec(key, spec)?;
                hop_prev_identities[idx].insert(spec.crypto_identity());
                hop_specs.push(spec);
            }
            matched_any_hop = true;
            planned.push(PlannedSignature {
                key,
                target: PlannedTarget::RootHop(idx),
                specs: hop_specs,
            });
        }
        if !matched_any_hop {
            return Err(BundleError::TrustChainInvalid {
                detail: "export root signer key_id is not authorized in any TUF root chain entry",
            });
        }
    }

    for role in [
        BundleRole::Timestamp,
        BundleRole::Snapshot,
        BundleRole::Targets,
        BundleRole::Manifest,
    ] {
        let satisfied = non_root_identities.get(&role).map_or(0, BTreeSet::len);
        if satisfied < role_threshold(active_root, role)? {
            return Err(BundleError::TrustChainInvalid {
                detail: "export signers do not satisfy active TUF role threshold",
            });
        }
    }

    for (idx, root_meta) in root_chain.iter().enumerate() {
        let cur_threshold = role_threshold(root_meta, BundleRole::Root)?;
        if idx == 0 {
            if !hop_current_identities[0].is_empty()
                && hop_current_identities[0].len() < cur_threshold
            {
                return Err(BundleError::TrustChainInvalid {
                    detail: "export signers do not satisfy base TUF root threshold",
                });
            }
        } else {
            let prev_threshold = role_threshold(&root_chain[idx - 1], BundleRole::Root)?;
            if hop_prev_identities[idx].len() < prev_threshold {
                return Err(BundleError::TrustChainInvalid {
                    detail: "export signers do not satisfy prior TUF root rotation threshold",
                });
            }
            if hop_current_identities[idx].len() < cur_threshold {
                return Err(BundleError::TrustChainInvalid {
                    detail: "export signers do not satisfy rotated TUF root threshold",
                });
            }
        }
    }

    Ok(planned)
}

fn len_u64(len: usize, dimension: &'static str) -> Result<u64, BundleError> {
    u64::try_from(len).map_err(|_| BundleError::SizeLimit { dimension })
}

/// Build and sign a deterministic `MNB-1` portable bundle archive.
///
/// Enforces the production HQC-3 stop gate fail-closed for protected payload classes, computes
/// dual SHA-256 + SHA-512 digests, emits canonical MCJ-1 metadata across an acyclic TUF DAG
/// (`timestamp -> snapshot -> targets -> manifest -> objects/roots`), signs all required roles via
/// `munio-custody`, and serializes entries in strict lexical UTF-8 order under `MNB-1` ustar rules.
///
/// # Errors
///
/// Returns [`BundleError`] on protected-class stop-gate refusal, invalid roots/objects, custody
/// signing error, or archive size/count limit violation.
#[expect(
    clippy::too_many_lines,
    reason = "Deterministic archive assembly keeps digest, manifest, TUF, and signature ordering linear"
)]
pub fn export_bundle(req: &ExportRequest<'_>) -> Result<ExportedBundle, BundleError> {
    req.limits.validate()?;
    if req.payload_class.is_protected() {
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
    if req.root_chain.is_empty() {
        return Err(BundleError::TrustChainInvalid {
            detail: "export requires at least one TUF root metadata document",
        });
    }
    if req.role_signers.len() > req.limits.max_detached_signatures {
        return Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        });
    }

    let mut archive_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest_entries_map: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    let mut targets_map: BTreeMap<String, TargetFileDigest> = BTreeMap::new();

    // 1. Validate contiguous root chain and encode trust/root/<version>.json entries.
    let mut prev_ver: Option<u64> = None;
    let mut encoded_roots: Vec<(String, Vec<u8>)> = Vec::with_capacity(req.root_chain.len());
    for root in &req.root_chain {
        root.validate()?;
        if root.artifact_class != req.artifact_class {
            return Err(BundleError::TrustChainInvalid {
                detail: "root chain artifact_class mismatch",
            });
        }
        if let Some(pv) = prev_ver
            && Some(root.version) != pv.checked_add(1)
        {
            return Err(BundleError::TrustChainInvalid {
                detail: "export root chain must be strictly contiguous (N -> N+1)",
            });
        }
        prev_ver = Some(root.version);
        let root_path = format!("trust/root/{}.json", root.version);
        let root_bytes = root.to_mcj1_bytes_with_max_depth(req.limits.max_nesting_depth)?;
        let r_sha256 = try_sha256(&root_bytes)?;
        let r_sha512 = try_sha512(&root_bytes)?;
        let r_size = len_u64(root_bytes.len(), "single_object_bytes")?;
        if r_size > req.limits.max_single_object_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            });
        }
        manifest_entries_map.insert(
            root_path.clone(),
            ManifestEntry {
                path: root_path.clone(),
                size: r_size,
                sha256: r_sha256,
                sha512: r_sha512,
                content_kind: EntryContentKind::TrustRoot,
                extra_fields: BTreeMap::new(),
            },
        );
        archive_map.insert(root_path.clone(), root_bytes.clone());
        encoded_roots.push((root_path, root_bytes));
    }

    // 2. Content-address every payload object under objects/<algorithm>/<hex>.
    for obj in &req.objects {
        if !matches!(
            obj.content_kind,
            EntryContentKind::Object
                | EntryContentKind::EvidenceRecord
                | EntryContentKind::SealedEnvelope
        ) {
            return Err(BundleError::SchemaViolation {
                detail: "export object content_kind must be an object kind",
            });
        }
        let sha256_d = try_sha256(&obj.data)?;
        let sha512_d = try_sha512(&obj.data)?;
        let hex = match obj.algorithm {
            ObjectDigestAlgorithm::Sha256 => sha256_d.to_hex(),
        };
        let path = format!("objects/{}/{hex}", obj.algorithm.as_str());
        let size = len_u64(obj.data.len(), "single_object_bytes")?;
        if size > req.limits.max_single_object_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            });
        }
        if archive_map.contains_key(&path) {
            return Err(BundleError::SchemaViolation {
                detail: "duplicate content-addressed object in export request",
            });
        }
        targets_map.insert(
            path.clone(),
            TargetFileDigest {
                size,
                sha256: sha256_d,
                sha512: sha512_d,
            },
        );
        manifest_entries_map.insert(
            path.clone(),
            ManifestEntry {
                path: path.clone(),
                size,
                sha256: sha256_d,
                sha512: sha512_d,
                content_kind: obj.content_kind,
                extra_fields: obj.extra_fields.clone(),
            },
        );
        archive_map.insert(path, obj.data.clone());
    }

    if manifest_entries_map.len() > req.limits.max_manifest_objects {
        return Err(BundleError::SizeLimit {
            dimension: "manifest_objects",
        });
    }
    // 3. Encode manifest.json (commits to trust/root/* and objects/*, never itself/TUF/sigs).
    let manifest = BundleManifest {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        bundle_format: MNB1_BUNDLE_FORMAT.to_owned(),
        bundle_id: req.bundle_id.clone(),
        artifact_class: req.artifact_class,
        tenant_id: req.tenant_id.clone(),
        created_at_epoch_secs: req.created_at_epoch_secs,
        crypto_profile: req.crypto_profile,
        crypto_profile_epoch: req.crypto_profile_epoch,
        crypto_selection_ref: req.crypto_selection_ref,
        payload_class: req.payload_class,
        sealed_projection: None,
        entries: manifest_entries_map.into_values().collect(),
        critical_extensions: Vec::new(),
        extra_fields: req.manifest_extra_fields.clone(),
    };
    let manifest_bytes = manifest.to_mcj1_bytes_with_max_depth(req.limits.max_nesting_depth)?;
    let manifest_size = len_u64(manifest_bytes.len(), "manifest_bytes")?;
    if manifest_size > req.limits.max_manifest_bytes {
        return Err(BundleError::SizeLimit {
            dimension: "manifest_bytes",
        });
    }
    let manifest_sha256 = try_sha256(&manifest_bytes)?;
    let manifest_sha512 = try_sha512(&manifest_bytes)?;
    archive_map.insert("manifest.json".to_owned(), manifest_bytes.clone());

    // 4. Encode trust/targets.json -> trust/snapshot.json -> trust/timestamp.json.
    targets_map.insert(
        "manifest.json".to_owned(),
        TargetFileDigest {
            size: manifest_size,
            sha256: manifest_sha256,
            sha512: manifest_sha512,
        },
    );
    let targets = TufTargetsMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: req.targets_version,
        expires_at_epoch_secs: req.targets_expires_at_epoch_secs,
        targets: targets_map,
        critical_extensions: Vec::new(),
    };
    let targets_bytes = targets.to_mcj1_bytes()?;
    check_byte_limit(
        targets_bytes.len(),
        req.limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    let targets_size = len_u64(targets_bytes.len(), "single_object_bytes")?;
    let targets_sha256 = try_sha256(&targets_bytes)?;
    let targets_sha512 = try_sha512(&targets_bytes)?;
    archive_map.insert("trust/targets.json".to_owned(), targets_bytes.clone());

    let snapshot = TufSnapshotMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: req.snapshot_version,
        expires_at_epoch_secs: req.snapshot_expires_at_epoch_secs,
        targets_version: req.targets_version,
        targets_size,
        targets_sha256,
        targets_sha512,
        manifest_size,
        manifest_sha256,
        manifest_sha512,
        critical_extensions: Vec::new(),
    };
    let snapshot_bytes = snapshot.to_mcj1_bytes()?;
    check_byte_limit(
        snapshot_bytes.len(),
        req.limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    let snapshot_size = len_u64(snapshot_bytes.len(), "single_object_bytes")?;
    let snapshot_sha256 = try_sha256(&snapshot_bytes)?;
    let snapshot_sha512 = try_sha512(&snapshot_bytes)?;
    archive_map.insert("trust/snapshot.json".to_owned(), snapshot_bytes.clone());

    let timestamp = TufTimestampMetadata {
        schema_version: MNB1_SCHEMA_VERSION.to_owned(),
        version: req.timestamp_version,
        expires_at_epoch_secs: req.timestamp_expires_at_epoch_secs,
        snapshot_version: req.snapshot_version,
        snapshot_size,
        snapshot_sha256,
        snapshot_sha512,
        critical_extensions: Vec::new(),
    };
    let timestamp_bytes = timestamp.to_mcj1_bytes()?;
    check_byte_limit(
        timestamp_bytes.len(),
        req.limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    archive_map.insert("trust/timestamp.json".to_owned(), timestamp_bytes.clone());

    // 5. Validate signer authorization, suites, and role/rotation quorums before signing.
    let planned_sigs = validate_and_plan_export_signatures(&req.root_chain, req.role_signers)?;
    if planned_sigs.len() > req.limits.max_detached_signatures {
        return Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        });
    }
    for PlannedSignature { key, target, specs } in planned_sigs {
        let (sig_path, target_path, subject_bytes): (String, &str, &[u8]) = match target {
            PlannedTarget::RootHop(idx) => {
                let root_meta = &req.root_chain[idx];
                let (root_path, root_bytes) = &encoded_roots[idx];
                (
                    format!("signatures/root/{}/{}.json", root_meta.version, key.key_id),
                    root_path.as_str(),
                    root_bytes.as_slice(),
                )
            }
            PlannedTarget::Timestamp => (
                format!("signatures/timestamp/{}.json", key.key_id),
                "trust/timestamp.json",
                &timestamp_bytes,
            ),
            PlannedTarget::Snapshot => (
                format!("signatures/snapshot/{}.json", key.key_id),
                "trust/snapshot.json",
                &snapshot_bytes,
            ),
            PlannedTarget::Targets => (
                format!("signatures/targets/{}.json", key.key_id),
                "trust/targets.json",
                &targets_bytes,
            ),
            PlannedTarget::Manifest => (
                format!("signatures/manifest/{}.json", key.key_id),
                "manifest.json",
                &manifest_bytes,
            ),
        };
        insert_signed_detached_entry(
            key,
            sig_path,
            target_path,
            subject_bytes,
            &specs,
            req,
            &mut archive_map,
        )?;
    }

    // 6. Emit deterministic canonical MNB-1 POSIX ustar archive (BTreeMap keys are sorted lexically).
    let archive_bytes = write_mnb1_archive(
        archive_map
            .iter()
            .map(|(path, data)| (path.as_str(), data.as_slice())),
        req.limits,
    )?;
    let archive_sha512 = try_sha512(&archive_bytes)?;

    Ok(ExportedBundle {
        archive_bytes,
        manifest_bytes,
        manifest_sha512,
        archive_sha512,
    })
}

fn check_byte_limit(len: usize, max: u64, dimension: &'static str) -> Result<(), BundleError> {
    if len_u64(len, dimension)? > max {
        return Err(BundleError::SizeLimit { dimension });
    }
    Ok(())
}

fn signature_matches_key_spec(
    sig: &DetachedSignatureFile,
    spec: &TufKeySpec,
) -> Result<(), BundleError> {
    if sig.suite != spec.suite {
        return Err(BundleError::TrustChainInvalid {
            detail: "committed detached signature suite disagrees with TUF root key specification",
        });
    }
    if sig.components.len() != spec.components.len()
        || sig
            .components
            .iter()
            .zip(spec.components.iter())
            .any(|(comp, trusted)| {
                comp.algorithm != trusted.algorithm || comp.key_id != trusted.key_id
            })
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "committed detached signature components disagree with TUF root key specification",
        });
    }
    Ok(())
}

/// Deterministically re-serialize an already-authenticated `MNB-1` archive solely from its
/// committed [`CommittedBundleRecord`], without requiring signing keys or the original
/// [`ExportRequest`].
///
/// # Structural integrity vs. cryptographic authentication
///
/// This function validates **structural integrity** of committed storage state prior to emitting
/// archive bytes:
/// - admission [`BundleLimits`] across manifest, metadata, objects, and signatures;
/// - canonical MCJ-1 parsing of `manifest.json`, TUF metadata, and detached signatures;
/// - strict root-chain contiguity, artifact-class agreement, pinned-root anchor integrity, and
///   boundary validation between [`CommittedBundleRecord::unverified_pre_pin_roots`] (`< pinned`)
///   and [`CommittedBundleRecord::trust_roots`] (starting at `pinned` with matching digest, or
///   `pinned + 1` for omitted-pin rotation);
/// - exact content-addressed object path digests (`objects/<alg>/<hex>`), manifest bijection, and
///   the full TUF commitment graph (`timestamp -> snapshot -> targets -> manifest/objects`);
/// - detached signature path/role/key/domain/target/subject-digest binding, authorized root key
///   membership (rejecting orphan or unauthorized signatures), and role/rotation threshold counts.
///
/// It does **not** perform cryptographic signature verification and **never** serves as fresh
/// cryptographic authentication. Cryptographic authentication against an out-of-band pinned trust
/// root remains strictly the responsibility of [`crate::import::verify_and_import_bundle`].
///
/// # Errors
///
/// Returns [`BundleError`] if limits, canonical MCJ-1 metadata schemas, path classes, root-chain
/// continuity, content addresses, manifest bijection, TUF commitments, or detached signature
/// structural bindings fail validation.
#[expect(
    clippy::too_many_lines,
    reason = "Keeping committed-state structural validation and deterministic archive assembly linear makes audit order unambiguous"
)]
pub fn reexport_committed_bundle(
    committed: &CommittedBundleRecord,
    limits: BundleLimits,
) -> Result<ExportedBundle, BundleError> {
    limits.validate()?;
    check_byte_limit(
        committed.manifest_bytes.len(),
        limits.max_manifest_bytes,
        "manifest_bytes",
    )?;
    let manifest = BundleManifest::from_mcj1_bytes_with_max_depth(
        &committed.manifest_bytes,
        limits.max_nesting_depth,
    )?;
    if manifest.entries.len() > limits.max_manifest_objects {
        return Err(BundleError::SizeLimit {
            dimension: "manifest_objects",
        });
    }
    let manifest_len = len_u64(committed.manifest_bytes.len(), "manifest_bytes")?;
    let manifest_sha256 = try_sha256(&committed.manifest_bytes)?;
    let manifest_sha512 = try_sha512(&committed.manifest_bytes)?;
    if manifest_sha512 != committed.manifest_sha512 {
        return Err(BundleError::DigestMismatch {
            path: "manifest.json".to_owned(),
        });
    }
    committed.pinned_root.validate()?;
    if committed.pinned_root.artifact_class != manifest.artifact_class {
        return Err(BundleError::TrustChainInvalid {
            detail: "committed pinned TUF root artifact_class disagrees with manifest",
        });
    }
    let pinned_canonical_bytes = committed.pinned_root.to_mcj1_bytes()?;
    if try_sha512(&pinned_canonical_bytes)? != committed.pinned_root_sha512 {
        return Err(BundleError::TrustChainInvalid {
            detail: "committed pinned TUF root canonical digest disagrees with pinned_root_sha512",
        });
    }
    let pinned_ver = committed.pinned_root.version;
    let Some(&min_verified_root_ver) = committed.trust_roots.keys().next() else {
        return Err(BundleError::MissingEntry {
            path: "trust/root/1.json".to_owned(),
        });
    };
    if let Some(&max_pre_pin_ver) = committed.unverified_pre_pin_roots.keys().next_back()
        && max_pre_pin_ver >= pinned_ver
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "unverified pre-pin TUF root overlaps or exceeds pinned root version",
        });
    }
    if min_verified_root_ver != pinned_ver
        && Some(min_verified_root_ver) != pinned_ver.checked_add(1)
    {
        return Err(BundleError::TrustChainInvalid {
            detail: "committed verified trust root chain does not start at pinned root or immediate successor",
        });
    }
    if committed.signatures.len() > limits.max_detached_signatures {
        return Err(BundleError::SizeLimit {
            dimension: "detached_signatures",
        });
    }

    let mut archive_map: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut manifestable: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut subject_digests: BTreeMap<String, (Sha256Digest, Sha512Digest)> = BTreeMap::new();
    archive_map.insert(
        "manifest.json".to_owned(),
        committed.manifest_bytes.as_slice(),
    );
    subject_digests.insert(
        "manifest.json".to_owned(),
        (manifest_sha256, manifest_sha512),
    );

    let mut all_roots: BTreeMap<u64, TufRootMetadata> = BTreeMap::new();
    let mut prev_root_ver: Option<u64> = None;
    for (&ver, root_bytes) in committed
        .unverified_pre_pin_roots
        .iter()
        .chain(committed.trust_roots.iter())
    {
        check_byte_limit(
            root_bytes.len(),
            limits.max_single_object_bytes,
            "single_object_bytes",
        )?;
        let parsed =
            TufRootMetadata::from_mcj1_bytes_with_max_depth(root_bytes, limits.max_nesting_depth)?;
        if parsed.version != ver {
            return Err(BundleError::TrustChainInvalid {
                detail: "committed TUF root version disagrees with map key",
            });
        }
        if parsed.artifact_class != manifest.artifact_class {
            return Err(BundleError::TrustChainInvalid {
                detail: "committed TUF root artifact_class disagrees with manifest",
            });
        }
        if let Some(prev) = prev_root_ver
            && Some(ver) != prev.checked_add(1)
        {
            return Err(BundleError::TrustChainInvalid {
                detail: "committed TUF root chain is not strictly contiguous",
            });
        }
        prev_root_ver = Some(ver);
        let path = format!("trust/root/{ver}.json");
        let root_sha256 = try_sha256(root_bytes)?;
        let root_sha512 = try_sha512(root_bytes)?;
        if ver == pinned_ver && root_sha512 != committed.pinned_root_sha512 {
            return Err(BundleError::TrustChainInvalid {
                detail: "archive root at pinned version diverges from pinned digest",
            });
        }
        subject_digests.insert(path.clone(), (root_sha256, root_sha512));
        manifestable.insert(path.clone(), root_bytes.as_slice());
        archive_map.insert(path, root_bytes.as_slice());
        all_roots.insert(ver, parsed);
    }
    let Some(active_root) = all_roots.values().next_back() else {
        return Err(BundleError::MissingEntry {
            path: "trust/root/1.json".to_owned(),
        });
    };

    check_byte_limit(
        committed.timestamp_bytes.len(),
        limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    let timestamp = TufTimestampMetadata::from_mcj1_bytes_with_max_depth(
        &committed.timestamp_bytes,
        limits.max_nesting_depth,
    )?;
    let timestamp_sha256 = try_sha256(&committed.timestamp_bytes)?;
    let timestamp_sha512 = try_sha512(&committed.timestamp_bytes)?;
    subject_digests.insert(
        "trust/timestamp.json".to_owned(),
        (timestamp_sha256, timestamp_sha512),
    );
    archive_map.insert(
        "trust/timestamp.json".to_owned(),
        committed.timestamp_bytes.as_slice(),
    );

    check_byte_limit(
        committed.snapshot_bytes.len(),
        limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    let snapshot_len = len_u64(committed.snapshot_bytes.len(), "single_object_bytes")?;
    let snapshot_sha256 = try_sha256(&committed.snapshot_bytes)?;
    let snapshot_sha512 = try_sha512(&committed.snapshot_bytes)?;
    if snapshot_len != timestamp.snapshot_size
        || snapshot_sha256 != timestamp.snapshot_sha256
        || snapshot_sha512 != timestamp.snapshot_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "trust/snapshot.json".to_owned(),
        });
    }
    let snapshot = TufSnapshotMetadata::from_mcj1_bytes_with_max_depth(
        &committed.snapshot_bytes,
        limits.max_nesting_depth,
    )?;
    if snapshot.version != timestamp.snapshot_version {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF snapshot version disagrees with timestamp",
        });
    }
    subject_digests.insert(
        "trust/snapshot.json".to_owned(),
        (snapshot_sha256, snapshot_sha512),
    );
    archive_map.insert(
        "trust/snapshot.json".to_owned(),
        committed.snapshot_bytes.as_slice(),
    );

    check_byte_limit(
        committed.targets_bytes.len(),
        limits.max_single_object_bytes,
        "single_object_bytes",
    )?;
    let targets_len = len_u64(committed.targets_bytes.len(), "single_object_bytes")?;
    let targets_sha256 = try_sha256(&committed.targets_bytes)?;
    let targets_sha512 = try_sha512(&committed.targets_bytes)?;
    if targets_len != snapshot.targets_size
        || targets_sha256 != snapshot.targets_sha256
        || targets_sha512 != snapshot.targets_sha512
    {
        return Err(BundleError::DigestMismatch {
            path: "trust/targets.json".to_owned(),
        });
    }
    let targets = TufTargetsMetadata::from_mcj1_bytes_with_max_depth(
        &committed.targets_bytes,
        limits.max_nesting_depth,
    )?;
    if targets.version != snapshot.targets_version {
        return Err(BundleError::TrustChainInvalid {
            detail: "TUF targets version disagrees with snapshot",
        });
    }
    subject_digests.insert(
        "trust/targets.json".to_owned(),
        (targets_sha256, targets_sha512),
    );
    archive_map.insert(
        "trust/targets.json".to_owned(),
        committed.targets_bytes.as_slice(),
    );

    let mut object_path_digests: BTreeMap<&str, (ObjectDigestAlgorithm, String)> = BTreeMap::new();
    for (path, obj_bytes) in &committed.objects {
        let EntryPathClass::Object {
            algorithm,
            digest_hex,
        } = classify_entry_path(path)?
        else {
            return Err(BundleError::InvalidEntryPath {
                path: BundleError::sanitize(path),
            });
        };
        check_byte_limit(
            obj_bytes.len(),
            limits.max_single_object_bytes,
            "single_object_bytes",
        )?;
        object_path_digests.insert(path.as_str(), (algorithm, digest_hex));
        manifestable.insert(path.clone(), obj_bytes.as_slice());
        archive_map.insert(path.clone(), obj_bytes.as_slice());
    }

    let mut declared_paths: BTreeSet<&str> = BTreeSet::new();
    let mut verified_object_targets: BTreeMap<&str, TargetFileDigest> = BTreeMap::new();
    for m_entry in &manifest.entries {
        declared_paths.insert(m_entry.path.as_str());
        let Some(&payload) = manifestable.get(m_entry.path.as_str()) else {
            return Err(BundleError::MissingEntry {
                path: BundleError::sanitize(&m_entry.path),
            });
        };
        let payload_len = len_u64(payload.len(), "single_object_bytes")?;
        let (actual_sha256, actual_sha512) =
            if let Some(&digests) = subject_digests.get(m_entry.path.as_str()) {
                digests
            } else {
                (try_sha256(payload)?, try_sha512(payload)?)
            };
        if payload_len != m_entry.size
            || actual_sha256 != m_entry.sha256
            || actual_sha512 != m_entry.sha512
        {
            return Err(BundleError::DigestMismatch {
                path: BundleError::sanitize(&m_entry.path),
            });
        }
        if let Some((alg, expected_hex)) = object_path_digests.get(m_entry.path.as_str()) {
            let computed_hex = match alg {
                ObjectDigestAlgorithm::Sha256 => actual_sha256.to_hex(),
            };
            if computed_hex != *expected_hex {
                return Err(BundleError::DigestMismatch {
                    path: BundleError::sanitize(&m_entry.path),
                });
            }
            verified_object_targets.insert(
                m_entry.path.as_str(),
                TargetFileDigest {
                    size: payload_len,
                    sha256: actual_sha256,
                    sha512: actual_sha512,
                },
            );
        }
    }
    for path in manifestable.keys() {
        if !declared_paths.contains(path.as_str()) {
            return Err(BundleError::UndeclaredEntry {
                path: BundleError::sanitize(path),
            });
        }
    }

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

    for (&obj_path, cached_digest) in &verified_object_targets {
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
        if t_path != "manifest.json" && !verified_object_targets.contains_key(t_path.as_str()) {
            return Err(BundleError::MissingEntry {
                path: BundleError::sanitize(t_path),
            });
        }
    }

    let mut non_root_signers: BTreeMap<BundleRole, BTreeSet<CryptoKeyIdentity>> = BTreeMap::new();
    let mut root_cur_signers: BTreeMap<u64, BTreeSet<CryptoKeyIdentity>> = BTreeMap::new();
    let mut root_prev_signers: BTreeMap<u64, BTreeSet<CryptoKeyIdentity>> = BTreeMap::new();
    let mut root_versions_with_sigs: BTreeSet<u64> = BTreeSet::new();

    for (sig_path, sig_bytes) in &committed.signatures {
        let EntryPathClass::Signature {
            role,
            root_version,
            key_id,
        } = classify_entry_path(sig_path)?
        else {
            return Err(BundleError::InvalidEntryPath {
                path: BundleError::sanitize(sig_path),
            });
        };
        check_byte_limit(
            sig_bytes.len(),
            limits.max_signature_file_bytes,
            "signature_file_bytes",
        )?;
        let sig = DetachedSignatureFile::from_mcj1_bytes_with_max_depth(
            sig_bytes,
            limits.max_nesting_depth,
        )?;
        if sig.role != role || sig.key_id != key_id {
            return Err(BundleError::TrustChainInvalid {
                detail: "detached signature file role or key_id disagrees with path",
            });
        }
        if sig.domain != role.expected_domain() {
            return Err(BundleError::TrustChainInvalid {
                detail: "detached signature domain disagrees with role",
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
        let Some(&(target_sha256, target_sha512)) = subject_digests.get(&expected_target) else {
            return Err(BundleError::UndeclaredEntry {
                path: BundleError::sanitize(sig_path),
            });
        };
        if sig.subject_sha256 != target_sha256 || sig.subject_sha512 != target_sha512 {
            return Err(BundleError::DigestMismatch {
                path: BundleError::sanitize(&expected_target),
            });
        }

        if let Some(ver) = root_version {
            let cur_spec = all_roots
                .get(&ver)
                .and_then(|tr| authorized_key_spec_for_role(tr, BundleRole::Root, &key_id));
            let prev_root = ver.checked_sub(1).and_then(|pv| {
                all_roots
                    .get(&pv)
                    .or_else(|| (pv == pinned_ver).then_some(&committed.pinned_root))
            });
            let prev_spec = prev_root
                .and_then(|pr| authorized_key_spec_for_role(pr, BundleRole::Root, &key_id));
            if ver <= pinned_ver {
                // Mirror import ownership for roots at or below the pin: the current root owns
                // any signature whose logical key_id it authorizes, and the immediate predecessor
                // is consulted only when the current root does not authorize that key_id.
                if let Some(spec) = cur_spec {
                    signature_matches_key_spec(&sig, spec)?;
                    root_cur_signers
                        .entry(ver)
                        .or_default()
                        .insert(spec.crypto_identity());
                } else if let Some(spec) = prev_spec {
                    signature_matches_key_spec(&sig, spec)?;
                } else {
                    return Err(BundleError::UndeclaredEntry {
                        path: BundleError::sanitize(sig_path),
                    });
                }
            } else {
                if cur_spec.is_none() && prev_spec.is_none() {
                    return Err(BundleError::UndeclaredEntry {
                        path: BundleError::sanitize(sig_path),
                    });
                }
                if let Some(spec) = cur_spec {
                    signature_matches_key_spec(&sig, spec)?;
                    root_cur_signers
                        .entry(ver)
                        .or_default()
                        .insert(spec.crypto_identity());
                }
                if let Some(spec) = prev_spec {
                    signature_matches_key_spec(&sig, spec)?;
                    root_prev_signers
                        .entry(ver)
                        .or_default()
                        .insert(spec.crypto_identity());
                }
            }
            root_versions_with_sigs.insert(ver);
        } else {
            let Some(spec) = authorized_key_spec_for_role(active_root, role, &key_id) else {
                return Err(BundleError::UndeclaredEntry {
                    path: BundleError::sanitize(sig_path),
                });
            };
            signature_matches_key_spec(&sig, spec)?;
            non_root_signers
                .entry(role)
                .or_default()
                .insert(spec.crypto_identity());
        }
        archive_map.insert(sig_path.clone(), sig_bytes.as_slice());
    }

    for role in [
        BundleRole::Timestamp,
        BundleRole::Snapshot,
        BundleRole::Targets,
        BundleRole::Manifest,
    ] {
        let satisfied = non_root_signers.get(&role).map_or(0, BTreeSet::len);
        if satisfied < role_threshold(active_root, role)? {
            return Err(BundleError::TrustChainInvalid {
                detail: "committed signatures do not satisfy TUF role threshold",
            });
        }
    }

    let mut prev_verified_root = &committed.pinned_root;
    for (&ver, cur_root) in all_roots.range(min_verified_root_ver..) {
        let cur_threshold = role_threshold(cur_root, BundleRole::Root)?;
        if ver == pinned_ver {
            if root_versions_with_sigs.contains(&ver) {
                let satisfied = root_cur_signers.get(&ver).map_or(0, BTreeSet::len);
                if satisfied < cur_threshold {
                    return Err(BundleError::TrustChainInvalid {
                        detail: "committed signatures do not satisfy base TUF root threshold",
                    });
                }
            }
        } else {
            let prev_threshold = role_threshold(prev_verified_root, BundleRole::Root)?;
            let prev_satisfied = root_prev_signers.get(&ver).map_or(0, BTreeSet::len);
            let cur_satisfied = root_cur_signers.get(&ver).map_or(0, BTreeSet::len);
            if prev_satisfied < prev_threshold || cur_satisfied < cur_threshold {
                return Err(BundleError::TrustChainInvalid {
                    detail: "committed signatures do not satisfy TUF root rotation threshold",
                });
            }
        }
        prev_verified_root = cur_root;
    }

    let archive_bytes = write_mnb1_archive(
        archive_map
            .iter()
            .map(|(path, &data)| (path.as_str(), data)),
        limits,
    )?;
    let archive_sha512 = try_sha512(&archive_bytes)?;

    Ok(ExportedBundle {
        archive_bytes,
        manifest_bytes: committed.manifest_bytes.clone(),
        manifest_sha512,
        archive_sha512,
    })
}

#[derive(Clone, Copy)]
enum CanonicalMetadataKind {
    TrustRoot,
    TrustTimestamp,
    TrustSnapshot,
    TrustTargets,
    Signature,
}

impl CanonicalMetadataKind {
    fn validate(self, bytes: &[u8], max_nesting_depth: usize) -> Result<(), BundleError> {
        match self {
            Self::TrustRoot => {
                let _ = TufRootMetadata::from_mcj1_bytes_with_max_depth(bytes, max_nesting_depth)?;
            }
            Self::TrustTimestamp => {
                let _ =
                    TufTimestampMetadata::from_mcj1_bytes_with_max_depth(bytes, max_nesting_depth)?;
            }
            Self::TrustSnapshot => {
                let _ =
                    TufSnapshotMetadata::from_mcj1_bytes_with_max_depth(bytes, max_nesting_depth)?;
            }
            Self::TrustTargets => {
                let _ =
                    TufTargetsMetadata::from_mcj1_bytes_with_max_depth(bytes, max_nesting_depth)?;
            }
            Self::Signature => {
                let _ = DetachedSignatureFile::from_mcj1_bytes_with_max_depth(
                    bytes,
                    max_nesting_depth,
                )?;
            }
        }
        Ok(())
    }
}

/// Compare two `MNB-1` archives for lossless round-trip fidelity across raw object bytes,
/// canonical MCJ-1 manifest semantics (including preserved unknown optional fields), and
/// deterministic archive byte equality.
///
/// # Errors
///
/// Returns [`BundleError::RoundTripMismatch`] if entry sets, raw object bytes, or canonical MCJ-1
/// manifest/trust semantics diverge, or propagates parsing errors if either archive is malformed.
pub fn compare_round_trip(
    original_archive: &[u8],
    reexported_archive: &[u8],
    limits: &BundleLimits,
) -> Result<RoundTripReport, BundleError> {
    let orig_entries = read_mnb1_archive_borrowed(original_archive, *limits)?;
    let reex_entries = read_mnb1_archive_borrowed(reexported_archive, *limits)?;

    let orig_map: BTreeMap<&str, &[u8]> = orig_entries
        .iter()
        .map(|e| (e.path.as_str(), e.content))
        .collect();
    let reex_map: BTreeMap<&str, &[u8]> = reex_entries
        .iter()
        .map(|e| (e.path.as_str(), e.content))
        .collect();

    if orig_map.len() != reex_map.len() {
        return Err(BundleError::RoundTripMismatch {
            detail: "archive entry path sets diverge across round-trip",
        });
    }

    let mut object_count = 0usize;
    let mut sig_count = 0usize;
    let mut manifest_sha512_opt: Option<Sha512Digest> = None;

    for ((&path, &orig_bytes), (&reex_path, &reex_bytes)) in orig_map.iter().zip(reex_map.iter()) {
        if path != reex_path {
            return Err(BundleError::RoundTripMismatch {
                detail: "archive entry path sets diverge across round-trip",
            });
        }
        let orig_len = len_u64(orig_bytes.len(), "single_object_bytes")?;
        let reex_len = len_u64(reex_bytes.len(), "single_object_bytes")?;
        let metadata_kind = match classify_entry_path(path)? {
            EntryPathClass::Manifest => {
                if orig_len > limits.max_manifest_bytes || reex_len > limits.max_manifest_bytes {
                    return Err(BundleError::SizeLimit {
                        dimension: "manifest_bytes",
                    });
                }
                let m_orig = BundleManifest::from_mcj1_bytes_with_max_depth(
                    orig_bytes,
                    limits.max_nesting_depth,
                )?;
                let m_reex = BundleManifest::from_mcj1_bytes_with_max_depth(
                    reex_bytes,
                    limits.max_nesting_depth,
                )?;
                if m_orig.entries.len() > limits.max_manifest_objects
                    || m_reex.entries.len() > limits.max_manifest_objects
                {
                    return Err(BundleError::SizeLimit {
                        dimension: "manifest_objects",
                    });
                }
                if orig_bytes != reex_bytes {
                    return Err(BundleError::RoundTripMismatch {
                        detail: "manifest semantic fields or preserved extra_fields diverged",
                    });
                }
                manifest_sha512_opt = Some(try_sha512(reex_bytes)?);
                continue;
            }
            EntryPathClass::Object { .. } => {
                if orig_len > limits.max_single_object_bytes
                    || reex_len > limits.max_single_object_bytes
                {
                    return Err(BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    });
                }
                if orig_bytes != reex_bytes {
                    return Err(BundleError::RoundTripMismatch {
                        detail: "content-addressed object bytes diverged across round-trip",
                    });
                }
                object_count += 1;
                continue;
            }
            EntryPathClass::TrustRoot { .. } => CanonicalMetadataKind::TrustRoot,
            EntryPathClass::TrustTimestamp => CanonicalMetadataKind::TrustTimestamp,
            EntryPathClass::TrustSnapshot => CanonicalMetadataKind::TrustSnapshot,
            EntryPathClass::TrustTargets => CanonicalMetadataKind::TrustTargets,
            EntryPathClass::Signature { .. } => CanonicalMetadataKind::Signature,
        };
        if matches!(metadata_kind, CanonicalMetadataKind::Signature) {
            if orig_len > limits.max_signature_file_bytes
                || reex_len > limits.max_signature_file_bytes
            {
                return Err(BundleError::SizeLimit {
                    dimension: "signature_file_bytes",
                });
            }
            sig_count += 1;
            if sig_count > limits.max_detached_signatures {
                return Err(BundleError::SizeLimit {
                    dimension: "detached_signatures",
                });
            }
        } else if orig_len > limits.max_single_object_bytes
            || reex_len > limits.max_single_object_bytes
        {
            return Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            });
        }
        metadata_kind.validate(orig_bytes, limits.max_nesting_depth)?;
        metadata_kind.validate(reex_bytes, limits.max_nesting_depth)?;
        if orig_bytes != reex_bytes {
            return Err(BundleError::RoundTripMismatch {
                detail: "trust or signature metadata diverged across round-trip",
            });
        }
    }

    let manifest_sha512 = manifest_sha512_opt.ok_or(BundleError::RoundTripMismatch {
        detail: "manifest.json missing from compared archives",
    })?;
    let reexported_archive_sha512 = try_sha512(reexported_archive)?;

    Ok(RoundTripReport {
        archive_bytes_identical: original_archive == reexported_archive,
        object_count,
        manifest_sha512,
        reexported_archive_sha512,
    })
}

#[cfg(test)]
mod tests {
    use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
    use munio_crypto::registry::{SignatureDomain, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{CoSignatureEnvelope, ComponentSignature, TrustedComponentKey};
    use munio_custody::secret::SecretVec;
    use munio_custody::sign::SigningComponentKey;

    use super::{
        RoleSigningKey, signature_matches_key_spec, validate_signer_matches_spec,
        verify_exported_envelope_against_spec,
    };
    use crate::error::BundleError;
    use crate::manifest::{BundleRole, DetachedSignatureFile, MNB1_SCHEMA_VERSION, TufKeySpec};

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

    fn sample_spec_and_envelope(
        suite: SignatureSuite,
        domain: SignatureDomain,
        subject: &[u8],
    ) -> Result<(TufKeySpec, CoSignatureEnvelope), DigestError> {
        let trusted: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: alg.to_owned(),
                key_id: format!("k-c{idx}"),
                public_key: vec![0x11u8.wrapping_add(idx as u8); 32],
            })
            .collect();
        let components: Vec<ComponentSignature> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| ComponentSignature {
                algorithm: alg.to_owned(),
                key_id: format!("k-c{idx}"),
                signature: vec![0x22u8.wrapping_add(idx as u8); 64],
            })
            .collect();
        let spec = TufKeySpec {
            suite,
            components: trusted,
        };
        let env = CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256: try_sha256(subject)?,
            subject_sha512: try_sha512(subject)?,
            canonical_subject: subject.to_vec(),
            components,
        };
        Ok((spec, env))
    }

    #[test]
    fn verify_exported_envelope_against_spec_rejects_domain_suite_count_and_identity_mismatches()
    -> Result<(), DigestError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let domain = SignatureDomain::ContentManifest;
        let subject = b"{\"schema_version\":\"0.1\"}";
        let (spec, env) = sample_spec_and_envelope(suite, domain, subject)?;

        // Baseline valid envelope passes under accepting verifier and fails under rejecting verifier.
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &env,
                &spec,
                &AcceptAllVerifier,
            ),
            Ok(())
        );
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &env,
                &spec,
                &RejectAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature failed verification against TUF root public key",
            })
        );

        // Domain mismatch.
        let mut bad_domain = env.clone();
        bad_domain.domain = SignatureDomain::TrustRootUpdate;
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &bad_domain,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature envelope domain or suite disagrees with TUF root key specification",
            })
        );

        // Envelope suite mismatch.
        let mut bad_env_suite = env.clone();
        bad_env_suite.suite = SignatureSuite::Mns2Ed25519MlDsa65;
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &bad_env_suite,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature envelope domain or suite disagrees with TUF root key specification",
            })
        );

        // Key-spec suite mismatch.
        let mut bad_spec_suite = spec.clone();
        bad_spec_suite.suite = SignatureSuite::Mns2Ed25519MlDsa65;
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &env,
                &bad_spec_suite,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature envelope domain or suite disagrees with TUF root key specification",
            })
        );

        // Missing component (fewer components than key spec).
        let mut missing_comp = env.clone();
        missing_comp.components.pop();
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &missing_comp,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature component count disagrees with TUF root key specification",
            })
        );

        // Extra component (more components than key spec).
        let mut extra_comp = env.clone();
        if let Some(last) = extra_comp.components.last().cloned() {
            extra_comp.components.push(last);
        }
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &extra_comp,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature component count disagrees with TUF root key specification",
            })
        );

        // Component algorithm mismatch (same key_id, wrong algorithm).
        let mut bad_alg = env.clone();
        bad_alg.components[1].algorithm = "ed25519".to_owned();
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &bad_alg,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature component algorithm or key_id disagrees with TUF root key specification",
            })
        );

        // Component key_id mismatch (same algorithm, wrong key_id).
        let mut bad_kid = env;
        bad_kid.components[0].key_id = "forged-c0".to_owned();
        assert_eq!(
            verify_exported_envelope_against_spec(
                domain,
                suite,
                subject,
                &bad_kid,
                &spec,
                &AcceptAllVerifier,
            ),
            Err(BundleError::TrustChainInvalid {
                detail: "exported signature component algorithm or key_id disagrees with TUF root key specification",
            })
        );
        Ok(())
    }

    #[test]
    fn signature_matches_key_spec_rejects_suite_count_algorithm_and_key_id_mismatches()
    -> Result<(), DigestError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let domain = SignatureDomain::ContentManifest;
        let subject = b"{\"schema_version\":\"0.1\"}";
        let (spec, env) = sample_spec_and_envelope(suite, domain, subject)?;
        let base_sig = DetachedSignatureFile {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            role: BundleRole::Timestamp,
            key_id: "ts-k1".to_owned(),
            target_path: "trust/timestamp.json".to_owned(),
            domain,
            suite,
            subject_sha256: env.subject_sha256,
            subject_sha512: env.subject_sha512,
            components: env.components,
            exception_ref: None,
            assurance_label: None,
            critical_extensions: Vec::new(),
        };

        assert_eq!(signature_matches_key_spec(&base_sig, &spec), Ok(()));

        let mut wrong_suite = base_sig.clone();
        wrong_suite.suite = SignatureSuite::Mns2Ed25519MlDsa65;
        assert_eq!(
            signature_matches_key_spec(&wrong_suite, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "committed detached signature suite disagrees with TUF root key specification",
            })
        );

        let mut short_comps = base_sig.clone();
        short_comps.components.pop();
        assert_eq!(
            signature_matches_key_spec(&short_comps, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "committed detached signature components disagree with TUF root key specification",
            })
        );

        let mut wrong_alg = base_sig.clone();
        wrong_alg.components[0].algorithm = "ml-dsa-65".to_owned();
        assert_eq!(
            signature_matches_key_spec(&wrong_alg, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "committed detached signature components disagree with TUF root key specification",
            })
        );

        let mut wrong_kid = base_sig;
        wrong_kid.components[0].key_id = "other-c0".to_owned();
        assert_eq!(
            signature_matches_key_spec(&wrong_kid, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "committed detached signature components disagree with TUF root key specification",
            })
        );
        Ok(())
    }

    #[test]
    fn validate_signer_matches_spec_rejects_suite_count_algorithm_and_key_id_mismatches()
    -> Result<(), DigestError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (spec, _) = sample_spec_and_envelope(
            suite,
            SignatureDomain::ContentManifest,
            b"{\"schema_version\":\"0.1\"}",
        )?;
        let make_role_signer =
            |signer_suite: SignatureSuite, comps: Vec<(&str, &str)>| RoleSigningKey {
                role: BundleRole::Timestamp,
                key_id: "ts-k1".to_owned(),
                suite: signer_suite,
                signing_keys: comps
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (alg, kid))| SigningComponentKey {
                        algorithm: alg.to_owned(),
                        key_id: kid.to_owned(),
                        secret_key: SecretVec::new(vec![0x33u8.wrapping_add(idx as u8); 32]),
                    })
                    .collect(),
                exception_ref: None,
                assurance_label: None,
            };
        let matching_comps: Vec<(&str, &str)> = spec
            .components
            .iter()
            .map(|tk| (tk.algorithm.as_str(), tk.key_id.as_str()))
            .collect();

        // Exact match succeeds.
        let valid_signer = make_role_signer(suite, matching_comps.clone());
        assert_eq!(validate_signer_matches_spec(&valid_signer, &spec), Ok(()));

        // Suite mismatch rejected.
        let wrong_suite =
            make_role_signer(SignatureSuite::Mns2Ed25519MlDsa65, matching_comps.clone());
        assert_eq!(
            validate_signer_matches_spec(&wrong_suite, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "export signer suite disagrees with TUF root key specification",
            })
        );

        // Fewer components matching prefix of spec rejected (kills length || -> && mutant).
        let short_signer = make_role_signer(suite, matching_comps[..2].to_vec());
        assert_eq!(
            validate_signer_matches_spec(&short_signer, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "export signer components disagree with TUF root key specification",
            })
        );

        // Same length and key_ids, mismatched algorithm rejected (kills alg || key_id -> && mutant).
        let mut wrong_alg_comps = matching_comps.clone();
        wrong_alg_comps[0].0 = "ml-dsa-65";
        let wrong_alg = make_role_signer(suite, wrong_alg_comps);
        assert_eq!(
            validate_signer_matches_spec(&wrong_alg, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "export signer components disagree with TUF root key specification",
            })
        );

        // Same length and algorithms, mismatched key_id rejected (kills alg || key_id -> && mutant).
        let mut wrong_kid_comps = matching_comps;
        wrong_kid_comps[0].1 = "other-c0";
        let wrong_kid = make_role_signer(suite, wrong_kid_comps);
        assert_eq!(
            validate_signer_matches_spec(&wrong_kid, &spec),
            Err(BundleError::TrustChainInvalid {
                detail: "export signer components disagree with TUF root key specification",
            })
        );
        Ok(())
    }

    #[test]
    fn role_threshold_returns_explicit_error_when_role_missing() {
        let mut roles = super::BTreeMap::new();
        roles.insert(
            BundleRole::Timestamp,
            crate::manifest::TufRoleSpec {
                key_ids: vec!["ts-k1".to_owned()],
                threshold: 2,
            },
        );
        let root = super::TufRootMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            artifact_class: super::ArtifactClass::PolicyBundle,
            version: 1,
            expires_at_epoch_secs: 2_000_000_000,
            trust_floor_epoch: 1,
            revocation_epoch: 0,
            keys: super::BTreeMap::new(),
            roles,
            critical_extensions: Vec::new(),
        };

        assert_eq!(super::role_threshold(&root, BundleRole::Timestamp), Ok(2));
        assert_eq!(
            super::role_threshold(&root, BundleRole::Root),
            Err(BundleError::TrustChainInvalid {
                detail: "TUF root missing required role definition",
            })
        );
    }
}
