//! Immutable signed catalog snapshots and streaming Merkle-like content digests.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG, DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG,
    DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{Sha256DomainHasher, try_sha256_domain};
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::error::PatchError;

use super::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    is_valid_canonical_label, is_valid_catalog_id, is_valid_os_family, verify_signed_payload,
};

/// Category of software update managed by the patch catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateKind {
    /// Operating system kernel or base OS package.
    OsPackage,
    /// Third-party application package or installer.
    ThirdPartyApp,
    /// System or device firmware update.
    Firmware,
    /// Hardware or kernel driver update.
    Driver,
    /// Antivirus or security signature definition update.
    SecurityDefinition,
}

impl UpdateKind {
    pub(super) const fn as_canonical_str(self) -> &'static str {
        match self {
            Self::OsPackage => "os-package",
            Self::ThirdPartyApp => "third-party-app",
            Self::Firmware => "firmware",
            Self::Driver => "driver",
            Self::SecurityDefinition => "security-definition",
        }
    }
}

/// Severity classification driving SLA ceilings and prioritization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateSeverity {
    /// Critical security or stability fix.
    Critical,
    /// Important security or reliability update.
    Important,
    /// Moderate update.
    Moderate,
    /// Low-priority or routine enhancement.
    Low,
}

impl UpdateSeverity {
    pub(super) const fn as_canonical_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Important => "important",
            Self::Moderate => "moderate",
            Self::Low => "low",
        }
    }
}

/// Immutable artifact entry recorded inside a [`CatalogSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactEntry {
    /// Canonical artifact identifier (unique within the snapshot).
    pub artifact_id: String,
    /// Package or update family name matched **byte-exactly** (case-sensitive, no Unicode folding
    /// or interior whitespace collapsing) by [`super::VersionControlRule`] exclusions, blocklists,
    /// and pins. Must be non-empty, `<= MAX_ARTIFACT_NAME_BYTES`, trimmed of leading/trailing
    /// Unicode whitespace, and free of Unicode control characters.
    pub name: String,
    /// Canonical version string matched **byte-exactly** (case-sensitive, no Unicode folding or
    /// interior whitespace collapsing) by [`super::VersionControlRule`] blocklists and pins. Must
    /// be non-empty, `<= MAX_ARTIFACT_VERSION_BYTES`, trimmed of leading/trailing Unicode
    /// whitespace, and free of Unicode control characters.
    pub version: String,
    /// Update category.
    pub kind: UpdateKind,
    /// Assigned severity level.
    pub severity: UpdateSeverity,
    /// SHA-256 content digest of the verified artifact payload.
    pub content_digest: Sha256Digest,
    /// UTC Unix timestamp (seconds) when the upstream vendor published this version.
    pub published_at_secs: i64,
    /// Artifact-level minimum release age in seconds before general admission.
    pub release_age_policy_secs: u64,
    /// Whether installation requires a host reboot to take effect.
    pub requires_reboot: bool,
    /// OS families for which this artifact is applicable (e.g., `"linux-debian"`, `"windows-server"`).
    pub applicable_os_families: BTreeSet<String>,
    /// Artifact IDs that must already be installed or co-installed before installing this artifact.
    pub dependencies: Vec<String>,
    /// Older artifact IDs superseded by this artifact.
    pub supersedes: Vec<String>,
    /// Whether the vendor or catalog authority has revoked this artifact.
    pub revoked: bool,
}

/// Maximum allowed lifetime of a signed [`CatalogSnapshot`] in seconds (30 days).
pub const MAX_CATALOG_SNAPSHOT_TTL_SECS: u64 = 30 * 86_400;

/// Maximum allowed lifetime of a dual-approver [`super::EmergencyAgeWaiver`] in seconds (7 days).
pub const MAX_EMERGENCY_WAIVER_TTL_SECS: u64 = 7 * 86_400;

/// Maximum allowed lifetime of an owner-signed [`super::DecisionNotToPatch`] in seconds (90 days).
pub const MAX_DECISION_NOT_TO_PATCH_TTL_SECS: u64 = 90 * 86_400;

/// Maximum number of artifacts permitted in a single [`CatalogSnapshot`].
pub const MAX_CATALOG_ARTIFACTS: usize = 4_096;

/// Maximum number of revoked artifact IDs retained on a single [`super::ReleaseChannel`].
pub const MAX_CHANNEL_REVOKED_ARTIFACTS: usize = MAX_CATALOG_ARTIFACTS;

/// Maximum number of revoked payload content digests retained on a single [`super::ReleaseChannel`].
pub const MAX_CHANNEL_REVOKED_CONTENT_DIGESTS: usize = MAX_CATALOG_ARTIFACTS;

/// Maximum number of historical `(catalog_sequence, catalog_digest)` bindings retained per
/// [`super::ReleaseChannel`] for tenant-wide sequence equivocation detection.
pub const MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS: usize = MAX_CATALOG_ARTIFACTS;

/// Maximum number of overflowing emergency revocations persisted in a channel's quarantine pending
/// set per dimension (artifact IDs and payload content digests) before failing closed.
pub const MAX_PENDING_QUARANTINE_REVOCATIONS: usize = 256;

/// Percentage threshold (`0..=100`) of [`MAX_CHANNEL_REVOKED_ARTIFACTS`] or
/// [`MAX_CHANNEL_REVOKED_CONTENT_DIGESTS`] at which [`super::ReleaseChannel::revocation_capacity_status`]
/// raises an approaching-capacity warning.
pub const REVOCATION_CAPACITY_WARNING_PERCENT: usize = 85;

/// Maximum total dependency edges permitted across a single [`CatalogSnapshot`].
pub const MAX_CATALOG_DEPENDENCY_EDGES: usize = 16_384;

/// Maximum number of direct dependencies permitted on a single [`ArtifactEntry`].
pub const MAX_ARTIFACT_DEPENDENCIES: usize = 64;

/// Maximum number of `supersedes` entries permitted on a single [`ArtifactEntry`].
pub const MAX_ARTIFACT_SUPERSEDES: usize = 64;

/// Maximum permitted acyclic dependency chain depth inside a [`CatalogSnapshot`].
pub const MAX_DEPENDENCY_DEPTH: usize = 32;

/// Maximum byte length permitted for catalog snapshot, artifact, dependency, and supersedes IDs.
pub const MAX_CATALOG_ID_BYTES: usize = 256;

/// Maximum byte length permitted for [`CatalogSnapshot::metadata_source`].
pub const MAX_METADATA_SOURCE_BYTES: usize = 256;

/// Maximum byte length permitted for [`ArtifactEntry::name`].
pub const MAX_ARTIFACT_NAME_BYTES: usize = 256;

/// Maximum byte length permitted for [`ArtifactEntry::version`].
pub const MAX_ARTIFACT_VERSION_BYTES: usize = 128;

/// Maximum number of OS family tags permitted on a single [`ArtifactEntry`].
pub const MAX_APPLICABLE_OS_FAMILIES: usize = 32;

/// Maximum byte length permitted for a single OS family tag inside
/// [`ArtifactEntry::applicable_os_families`].
pub const MAX_OS_FAMILY_BYTES: usize = 64;

/// Maximum byte length permitted for [`super::EmergencyAgeWaiver::justification`].
pub const MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES: usize = 2_048;

/// Maximum byte length permitted for [`super::DecisionNotToPatch::justification`].
pub const MAX_DECISION_JUSTIFICATION_BYTES: usize = 4_096;

/// Maximum byte length permitted for [`super::DecisionNotToPatch::compensating_controls`].
pub const MAX_DECISION_COMPENSATING_CONTROLS_BYTES: usize = 4_096;

/// Maximum byte length permitted for [`super::VersionControlRule::reason`].
pub const MAX_VERSION_CONTROL_REASON_BYTES: usize = 2_048;

/// Immutable catalog snapshot payload pinned by digest for deterministic planning.
///
/// Trust is never represented by an unverified boolean field: callers must verify a snapshot
/// cryptographically into a [`VerifiedCatalogSnapshot`] before promoting channels or evaluating
/// patch eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSnapshot {
    /// Immutable snapshot identifier.
    pub snapshot_id: String,
    /// Tenant owning or subscribing to this snapshot.
    pub tenant_id: TenantId,
    /// Strictly increasing monotonic catalog sequence number (`>= 1`) providing anti-rollback
    /// protection across channel promotions and offline imports.
    pub catalog_sequence: u64,
    /// SHA-256 digest computed over the canonical snapshot content payload.
    pub catalog_digest: Sha256Digest,
    /// UTC creation timestamp in seconds.
    pub created_at_secs: i64,
    /// Exclusive UTC expiration timestamp in seconds (fresh iff `created_at_secs <= now_secs < expires_at_secs`).
    pub expires_at_secs: i64,
    /// Principal that signed the catalog snapshot.
    pub signer_id: PrincipalId,
    /// Metadata source descriptor (for example `"upstream-mirror"` or `"airgap-bundle"`).
    pub metadata_source: String,
    /// Artifacts keyed by `artifact_id`.
    pub artifacts: BTreeMap<String, ArtifactEntry>,
}

/// Compute the canonical MCJ-1 SHA-256 digest of a [`CatalogSnapshot`]'s content (all metadata
/// and artifact fields except `catalog_digest`).
///
/// Each [`ArtifactEntry`] is independently committed with a domain-separated MCJ-1 SHA-256 leaf
/// digest (`munio.patch.catalog-artifact-entry.v1`) and streamed in sorted `(map_key, leaf_digest)`
/// order through [`Sha256DomainHasher`] initialized with the registered
/// [`DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG`] (`munio:patch:catalog-artifacts-root:sha256:v1\0`)
/// before embedding `artifact_count` and `artifacts_root_digest` in the snapshot root
/// (`munio.patch.catalog-snapshot-content.v1`). This guarantees snapshots at full
/// [`MAX_CATALOG_ARTIFACTS`] and [`MAX_CATALOG_ID_BYTES`] ceilings stream with constant memory
/// and stay well within MCJ-1 document node and string-byte budgets.
///
/// # Errors
///
/// Returns [`PatchError::Mcj1`], [`PatchError::Digest`], or [`PatchError::InvalidField`] if
/// canonical encoding or hashing fails.
pub fn compute_catalog_snapshot_digest(
    snapshot: &CatalogSnapshot,
) -> Result<Sha256Digest, PatchError> {
    let mut artifacts_hasher =
        Sha256DomainHasher::try_new(DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG)?;
    let artifact_count_u64 = u64::try_from(snapshot.artifacts.len())
        .map_err(|_| PatchError::InvalidField { field: "artifacts" })?;
    artifacts_hasher.try_update(&artifact_count_u64.to_be_bytes())?;
    for (key, entry) in &snapshot.artifacts {
        let mut art = BTreeMap::new();
        art.insert(
            String::from("schema"),
            JsonValue::String(String::from("munio.patch.catalog-artifact-entry.v1")),
        );
        art.insert(
            String::from("artifact_id"),
            JsonValue::String(entry.artifact_id.clone()),
        );
        art.insert(String::from("name"), JsonValue::String(entry.name.clone()));
        art.insert(
            String::from("version"),
            JsonValue::String(entry.version.clone()),
        );
        art.insert(
            String::from("kind"),
            JsonValue::String(String::from(entry.kind.as_canonical_str())),
        );
        art.insert(
            String::from("severity"),
            JsonValue::String(String::from(entry.severity.as_canonical_str())),
        );
        art.insert(
            String::from("content_digest"),
            JsonValue::String(entry.content_digest.to_hex()),
        );
        art.insert(
            String::from("published_at_secs"),
            JsonValue::String(entry.published_at_secs.to_string()),
        );
        art.insert(
            String::from("release_age_policy_secs"),
            JsonValue::String(entry.release_age_policy_secs.to_string()),
        );
        art.insert(
            String::from("requires_reboot"),
            JsonValue::Bool(entry.requires_reboot),
        );
        art.insert(
            String::from("applicable_os_families"),
            JsonValue::Array(
                entry
                    .applicable_os_families
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        art.insert(
            String::from("dependencies"),
            JsonValue::Array(
                entry
                    .dependencies
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        art.insert(
            String::from("supersedes"),
            JsonValue::Array(
                entry
                    .supersedes
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        art.insert(String::from("revoked"), JsonValue::Bool(entry.revoked));
        let art_canonical = JsonValue::Object(art).to_canonical_string()?;
        let art_digest = try_sha256_domain(
            DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG,
            art_canonical.as_bytes(),
        )?;
        let key_len_u64 = u64::try_from(key.len()).map_err(|_| PatchError::InvalidField {
            field: "artifact_id",
        })?;
        artifacts_hasher.try_update(&key_len_u64.to_be_bytes())?;
        artifacts_hasher.try_update(key.as_bytes())?;
        artifacts_hasher.try_update(art_digest.as_bytes())?;
    }
    let artifacts_root_digest = artifacts_hasher.try_finalize()?;

    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.catalog-snapshot-content.v1")),
    );
    root.insert(
        String::from("snapshot_id"),
        JsonValue::String(snapshot.snapshot_id.clone()),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(snapshot.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("catalog_sequence"),
        JsonValue::String(snapshot.catalog_sequence.to_string()),
    );
    root.insert(
        String::from("created_at_secs"),
        JsonValue::String(snapshot.created_at_secs.to_string()),
    );
    root.insert(
        String::from("expires_at_secs"),
        JsonValue::String(snapshot.expires_at_secs.to_string()),
    );
    root.insert(
        String::from("signer_id"),
        JsonValue::String(snapshot.signer_id.as_str().to_owned()),
    );
    root.insert(
        String::from("metadata_source"),
        JsonValue::String(snapshot.metadata_source.clone()),
    );
    root.insert(
        String::from("artifact_count"),
        JsonValue::String(snapshot.artifacts.len().to_string()),
    );
    root.insert(
        String::from("artifacts_root_digest"),
        JsonValue::String(artifacts_root_digest.to_hex()),
    );

    let canonical = JsonValue::Object(root).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Encode the canonical MCJ-1 signing payload for a [`CatalogSnapshot`].
///
/// # Errors
///
/// Returns [`PatchError::Mcj1`] if canonicalization fails.
pub fn encode_catalog_snapshot_payload(snapshot: &CatalogSnapshot) -> Result<Vec<u8>, PatchError> {
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.catalog-snapshot.v1")),
    );
    root.insert(
        String::from("snapshot_id"),
        JsonValue::String(snapshot.snapshot_id.clone()),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(snapshot.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("catalog_sequence"),
        JsonValue::String(snapshot.catalog_sequence.to_string()),
    );
    root.insert(
        String::from("catalog_digest"),
        JsonValue::String(snapshot.catalog_digest.to_hex()),
    );
    root.insert(
        String::from("created_at_secs"),
        JsonValue::String(snapshot.created_at_secs.to_string()),
    );
    root.insert(
        String::from("expires_at_secs"),
        JsonValue::String(snapshot.expires_at_secs.to_string()),
    );
    root.insert(
        String::from("signer_id"),
        JsonValue::String(snapshot.signer_id.as_str().to_owned()),
    );
    root.insert(
        String::from("metadata_source"),
        JsonValue::String(snapshot.metadata_source.clone()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Validate that the condensation DAG of `artifacts` has longest acyclic path length
/// `<= MAX_DEPENDENCY_DEPTH` in strict `O(V + E)` time and `O(V)` space using iterative
/// Tarjan strongly-connected-components decomposition.
///
/// Strongly connected components representing dependency cycles collapse into single condensation
/// vertices so dense cyclic graphs never cause exponential DFS traversal while still permitting
/// [`evaluate_patch_eligibility`] to report [`InstallabilityStatus::BlockedByDependencyCycle`].
pub(super) fn validate_dependency_depth(
    artifacts: &BTreeMap<String, ArtifactEntry>,
) -> Result<(), PatchError> {
    let n = artifacts.len();
    if n == 0 {
        return Ok(());
    }

    let ids: Vec<&str> = artifacts.keys().map(String::as_str).collect();
    let id_to_idx: BTreeMap<&str, usize> =
        ids.iter().enumerate().map(|(idx, &id)| (id, idx)).collect();

    let mut adj: Vec<Vec<usize>> = Vec::with_capacity(n);
    for id in &ids {
        let mut neighbors = Vec::new();
        if let Some(entry) = artifacts.get(*id) {
            for dep in &entry.dependencies {
                if let Some(&dep_idx) = id_to_idx.get(dep.as_str()) {
                    neighbors.push(dep_idx);
                }
            }
        }
        adj.push(neighbors);
    }

    // Iterative Tarjan's SCC algorithm: emits components in reverse topological order.
    let mut index_counter: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
    let mut comp_of: Vec<usize> = vec![0; n];
    let mut comp_members: Vec<Vec<usize>> = Vec::new();

    // Explicit call stack: (node, remaining outgoing edge iterator).
    let mut call_stack: Vec<(usize, core::slice::Iter<'_, usize>)> = Vec::with_capacity(n);

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(index_counter);
        lowlink[start] = index_counter;
        index_counter = index_counter.saturating_add(1);
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, adj[start].iter()));

        while let Some((v, edges)) = call_stack.last_mut() {
            let v_node = *v;
            if let Some(&w) = edges.next() {
                if indices[w].is_none() {
                    indices[w] = Some(index_counter);
                    lowlink[w] = index_counter;
                    index_counter = index_counter.saturating_add(1);
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, adj[w].iter()));
                } else if on_stack[w]
                    && let Some(w_idx) = indices[w]
                {
                    lowlink[v_node] = lowlink[v_node].min(w_idx);
                }
            } else {
                call_stack.pop();
                if let Some((parent, _)) = call_stack.last() {
                    lowlink[*parent] = lowlink[*parent].min(lowlink[v_node]);
                }
                if indices[v_node] == Some(lowlink[v_node]) {
                    let comp_id = comp_members.len();
                    let mut members = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp_of[w] = comp_id;
                        members.push(w);
                        if w == v_node {
                            break;
                        }
                    }
                    comp_members.push(members);
                }
            }
        }
    }

    // Condensation DAG longest-path DP in reverse topological order (0..comp_members.len()).
    // Multi-node strongly connected components contribute their vertex count so large dependency
    // cycles are rejected fail-closed while small cycles remain reportable as
    // `BlockedByDependencyCycle`.
    let mut max_depth: Vec<usize> = vec![0; comp_members.len()];
    for (c_idx, members) in comp_members.iter().enumerate() {
        let mut best = 0usize;
        for &u in members {
            for &w in &adj[u] {
                let target_comp = comp_of[w];
                if target_comp != c_idx {
                    best = best.max(max_depth[target_comp].saturating_add(1));
                }
            }
        }
        if members.len() > 1 {
            best = best.saturating_add(members.len());
        }
        if best > MAX_DEPENDENCY_DEPTH {
            return Err(PatchError::CatalogDependencyLimitExceeded {
                reason: "catalog dependency chain exceeds maximum allowed depth",
            });
        }
        max_depth[c_idx] = best;
    }

    Ok(())
}

impl CatalogSnapshot {
    /// Validate linear structural bounds and bounded snapshot lifetime without hashing all
    /// artifact entries or traversing dependency graphs.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::EmptyCatalogSnapshot`], or
    /// [`PatchError::CatalogDependencyLimitExceeded`].
    pub fn validate_basic_bounds(&self) -> Result<(), PatchError> {
        if !is_valid_catalog_id(&self.snapshot_id) {
            return Err(PatchError::InvalidField {
                field: "snapshot_id",
            });
        }
        if self.catalog_sequence == 0 {
            return Err(PatchError::InvalidField {
                field: "catalog_sequence",
            });
        }
        if self.expires_at_secs <= self.created_at_secs
            || self.expires_at_secs.abs_diff(self.created_at_secs) > MAX_CATALOG_SNAPSHOT_TTL_SECS
        {
            return Err(PatchError::InvalidField {
                field: "expires_at_secs",
            });
        }
        if self.metadata_source.trim().is_empty()
            || self.metadata_source.len() > MAX_METADATA_SOURCE_BYTES
        {
            return Err(PatchError::InvalidField {
                field: "metadata_source",
            });
        }
        if self.artifacts.is_empty() {
            return Err(PatchError::EmptyCatalogSnapshot);
        }
        if self.artifacts.len() > MAX_CATALOG_ARTIFACTS {
            return Err(PatchError::CatalogDependencyLimitExceeded {
                reason: "catalog snapshot exceeds maximum allowed artifact count",
            });
        }
        let mut total_edges: usize = 0;
        for (key, entry) in &self.artifacts {
            if !is_valid_catalog_id(key)
                || entry.artifact_id != *key
                || !is_valid_canonical_label(&entry.name, MAX_ARTIFACT_NAME_BYTES)
                || !is_valid_canonical_label(&entry.version, MAX_ARTIFACT_VERSION_BYTES)
                || entry.applicable_os_families.len() > MAX_APPLICABLE_OS_FAMILIES
                || entry
                    .applicable_os_families
                    .iter()
                    .any(|os| !is_valid_os_family(os))
                || entry.dependencies.iter().any(|d| !is_valid_catalog_id(d))
                || entry.supersedes.iter().any(|s| !is_valid_catalog_id(s))
            {
                return Err(PatchError::InvalidField {
                    field: "artifact_entry",
                });
            }
            if entry.dependencies.len() > MAX_ARTIFACT_DEPENDENCIES {
                return Err(PatchError::CatalogDependencyLimitExceeded {
                    reason: "artifact exceeds maximum direct dependency fan-out",
                });
            }
            if entry.supersedes.len() > MAX_ARTIFACT_SUPERSEDES {
                return Err(PatchError::CatalogDependencyLimitExceeded {
                    reason: "artifact exceeds maximum supersedes fan-out",
                });
            }
            total_edges = total_edges.saturating_add(entry.dependencies.len());
            if total_edges > MAX_CATALOG_DEPENDENCY_EDGES {
                return Err(PatchError::CatalogDependencyLimitExceeded {
                    reason: "catalog snapshot exceeds maximum total dependency edges",
                });
            }
        }
        Ok(())
    }

    /// Recompute the canonical MCJ-1 digest of the snapshot content and verify it matches
    /// `self.catalog_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::Mcj1`], [`PatchError::Digest`], or
    /// [`PatchError::CatalogSnapshotDigestMismatch`].
    pub fn verify_content_digest(&self) -> Result<(), PatchError> {
        let computed = compute_catalog_snapshot_digest(self)?;
        if computed != self.catalog_digest {
            return Err(PatchError::CatalogSnapshotDigestMismatch);
        }
        Ok(())
    }

    /// Validate linear structural bounds and verify that `catalog_digest` matches the recomputed
    /// canonical digest of the snapshot content without traversing dependency graphs.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::EmptyCatalogSnapshot`],
    /// [`PatchError::CatalogDependencyLimitExceeded`], or
    /// [`PatchError::CatalogSnapshotDigestMismatch`].
    pub fn validate_basic_bounds_and_digest(&self) -> Result<(), PatchError> {
        self.validate_basic_bounds()?;
        self.verify_content_digest()
    }

    /// Validate structural integrity, dependency fan-out/depth bounds, and verify that
    /// `catalog_digest` matches the recomputed canonical digest of the snapshot content.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::EmptyCatalogSnapshot`],
    /// [`PatchError::CatalogDependencyLimitExceeded`], or
    /// [`PatchError::CatalogSnapshotDigestMismatch`].
    pub fn validate_structure(&self) -> Result<(), PatchError> {
        self.validate_basic_bounds_and_digest()?;
        validate_dependency_depth(&self.artifacts)?;
        Ok(())
    }

    /// Validate that this snapshot is neither future-dated nor expired at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::CatalogSnapshotFutureTimestamp`] if `created_at_secs > now_secs`, or
    /// [`PatchError::CatalogSnapshotExpired`] if `now_secs >= expires_at_secs`.
    pub fn validate_freshness(&self, now_secs: i64) -> Result<(), PatchError> {
        if self.created_at_secs > now_secs {
            return Err(PatchError::CatalogSnapshotFutureTimestamp {
                snapshot_id: self.snapshot_id.clone(),
            });
        }
        if now_secs >= self.expires_at_secs {
            return Err(PatchError::CatalogSnapshotExpired {
                snapshot_id: self.snapshot_id.clone(),
            });
        }
        Ok(())
    }
}

/// Cryptographically verified immutable catalog snapshot witness.
///
/// Constructed exclusively by [`VerifiedCatalogSnapshot::verify`] after structural validation,
/// canonical digest recomputation, authorized-signer verification, and strict policy-bound
/// co-signature verification in [`SignatureDomain::PatchCatalogSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCatalogSnapshot {
    snapshot: CatalogSnapshot,
    policy_decision: PolicyDecision,
}

impl VerifiedCatalogSnapshot {
    /// Verify `snapshot` structurally and cryptographically under `crypto`.
    ///
    /// Performs cheap structural bounds checks and authenticates the outer header co-signature
    /// before recomputing the full per-artifact content digest or traversing dependency graphs,
    /// preventing unauthenticated payloads from triggering bulk hashing or graph analysis.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if structural validation fails, `snapshot.signer_id` is not in
    /// `authorized_signers` for [`SignerPurpose::CatalogSnapshot`], co-signature verification
    /// fails, `catalog_digest` mismatches computed content, or dependency depth bounds are
    /// exceeded.
    pub fn verify(
        snapshot: CatalogSnapshot,
        envelope: &CoSignatureEnvelope,
        authorized_signers: &[AuthorizedSigner<'_>],
        crypto: &PatchCryptoContext<'_>,
    ) -> Result<Self, PatchError> {
        snapshot.validate_basic_bounds()?;
        let payload = encode_catalog_snapshot_payload(&snapshot)?;
        let policy_decision = verify_signed_payload(SignedPayloadVerification {
            expected_tenant: &snapshot.tenant_id,
            signer_id: &snapshot.signer_id,
            expected_purpose: SignerPurpose::CatalogSnapshot,
            expected_payload: &payload,
            expected_domain: SignatureDomain::PatchCatalogSnapshot,
            envelope,
            authorized_signers,
            crypto,
        })?;
        snapshot.verify_content_digest()?;
        validate_dependency_depth(&snapshot.artifacts)?;
        Ok(Self {
            snapshot,
            policy_decision,
        })
    }

    /// Borrow the verified underlying [`CatalogSnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &CatalogSnapshot {
        &self.snapshot
    }

    /// Cryptographic policy decision produced during verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Consume the witness and return the underlying [`CatalogSnapshot`].
    #[must_use]
    pub fn into_snapshot(self) -> CatalogSnapshot {
        self.snapshot
    }
}
