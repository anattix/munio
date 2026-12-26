//! Air-gapped offline catalog bundle verification, import, and bound channel promotion.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::registry::{PolicyDecision, SignatureDomain};
use munio_crypto::verify::CoSignatureEnvelope;

use crate::error::PatchError;

use super::channel::{
    DurableRevocationArchive, ReleaseChannel, check_sequence_digest_binding,
    check_tenant_sequence_digest_consistency, promote_channel_pointer_with_archive,
    resolve_channel_ancestry_with_archive,
};
use super::eligibility::{
    EndpointPatchProfile, PatchEligibilityContext, PatchEligibilityReport,
    evaluate_patch_eligibility_with_archive,
};
use super::snapshot::{CatalogSnapshot, VerifiedCatalogSnapshot};
use super::waiver::{
    ReleaseAgeGateInput, VerifiedEmergencyAgeWaiver, enforce_release_age_gate,
    index_verified_waivers,
};
use super::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    is_valid_catalog_id, verify_signed_payload,
};

/// Encode the canonical MCJ-1 signing payload for an outer [`OfflineCatalogBundle`],
/// cryptographically binding the destination `target_channel_id` alongside tenant, snapshot,
/// sequence, expiry, digest, and signer identity.
///
/// Validates `target_channel_id` and `snapshot_id` before copying or encoding any input fields.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `target_channel_id` or `snapshot_id` is invalid, or
/// [`PatchError::Mcj1`] if canonicalization fails.
pub fn encode_offline_bundle_payload(
    tenant_id: &TenantId,
    target_channel_id: &str,
    snapshot_id: &str,
    catalog_sequence: u64,
    expires_at_secs: i64,
    declared_catalog_digest: &Sha256Digest,
    bundle_signer_id: &PrincipalId,
) -> Result<Vec<u8>, PatchError> {
    if !is_valid_catalog_id(target_channel_id) {
        return Err(PatchError::InvalidField {
            field: "target_channel_id",
        });
    }
    if !is_valid_catalog_id(snapshot_id) {
        return Err(PatchError::InvalidField {
            field: "snapshot_id",
        });
    }
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.offline-catalog-bundle.v1")),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("target_channel_id"),
        JsonValue::String(target_channel_id.to_owned()),
    );
    root.insert(
        String::from("snapshot_id"),
        JsonValue::String(snapshot_id.to_owned()),
    );
    root.insert(
        String::from("catalog_sequence"),
        JsonValue::String(catalog_sequence.to_string()),
    );
    root.insert(
        String::from("expires_at_secs"),
        JsonValue::String(expires_at_secs.to_string()),
    );
    root.insert(
        String::from("declared_catalog_digest"),
        JsonValue::String(declared_catalog_digest.to_hex()),
    );
    root.insert(
        String::from("bundle_signer_id"),
        JsonValue::String(bundle_signer_id.as_str().to_owned()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}
/// IO-free port trait abstracting upstream or mirrored patch catalog metadata providers.
pub trait CatalogMetadataProvider {
    /// Retrieve a cryptographically verified [`VerifiedCatalogSnapshot`] for `tenant_id` and
    /// `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the snapshot cannot be fetched, verified, or matched to `tenant_id`.
    fn fetch_snapshot(
        &self,
        tenant_id: &TenantId,
        snapshot_id: &str,
    ) -> Result<VerifiedCatalogSnapshot, PatchError>;
}

/// Offline / air-gapped signed catalog bundle for disconnected deployments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineCatalogBundle {
    /// Destination release channel identifier cryptographically bound into the outer bundle
    /// envelope; must match the target [`ReleaseChannel::channel_id`].
    pub target_channel_id: String,
    /// Strictly increasing monotonic catalog sequence signed in the outer bundle envelope; must
    /// match `snapshot.catalog_sequence`.
    pub catalog_sequence: u64,
    /// Exclusive UTC expiration timestamp of the outer bundle envelope; must not exceed
    /// `snapshot.expires_at_secs`.
    pub expires_at_secs: i64,
    /// Expected SHA-256 digest of the bundled snapshot.
    pub declared_catalog_digest: Sha256Digest,
    /// Principal that signed the outer air-gapped bundle envelope.
    pub bundle_signer_id: PrincipalId,
    /// Co-signature envelope authenticating the outer bundle payload.
    pub bundle_envelope: CoSignatureEnvelope,
    /// Co-signature envelope authenticating the embedded [`CatalogSnapshot`].
    pub snapshot_envelope: CoSignatureEnvelope,
    /// Embedded catalog snapshot.
    pub snapshot: CatalogSnapshot,
}

/// Verified result of importing an air-gapped [`OfflineCatalogBundle`], preserving the signed
/// destination release channel binding, the signed outer bundle expiration timestamp, the embedded
/// [`VerifiedCatalogSnapshot`], and the outer bundle's cryptographic [`PolicyDecision`].
///
/// To promote the imported snapshot without losing its signed destination channel binding or outer
/// bundle deadline, pass this witness to [`promote_imported_offline_catalog`] (or use the atomic
/// [`import_and_promote_offline_catalog_bundle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedOfflineCatalog {
    target_channel_id: String,
    bundle_expires_at_secs: i64,
    snapshot: VerifiedCatalogSnapshot,
    bundle_policy_decision: PolicyDecision,
}

impl ImportedOfflineCatalog {
    /// Destination release channel identifier cryptographically bound by the signed outer bundle.
    #[must_use]
    pub fn target_channel_id(&self) -> &str {
        &self.target_channel_id
    }

    /// Exclusive UTC expiration timestamp in seconds cryptographically bound by the signed outer
    /// bundle.
    #[must_use]
    pub const fn bundle_expires_at_secs(&self) -> i64 {
        self.bundle_expires_at_secs
    }

    /// Borrow the underlying [`CatalogSnapshot`] metadata for read-only inspection.
    #[must_use]
    pub const fn raw_snapshot(&self) -> &CatalogSnapshot {
        self.snapshot.snapshot()
    }

    /// Cryptographic policy decision produced while verifying the embedded catalog snapshot.
    #[must_use]
    pub const fn snapshot_policy_decision(&self) -> PolicyDecision {
        self.snapshot.policy_decision()
    }

    /// Cryptographic policy decision produced while verifying the outer bundle co-signature.
    #[must_use]
    pub const fn bundle_policy_decision(&self) -> PolicyDecision {
        self.bundle_policy_decision
    }

    /// Snapshot identifier of the verified embedded catalog snapshot.
    #[must_use]
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot.snapshot().snapshot_id
    }

    /// Monotonic catalog sequence of the verified embedded catalog snapshot.
    #[must_use]
    pub const fn catalog_sequence(&self) -> u64 {
        self.snapshot.snapshot().catalog_sequence
    }

    /// SHA-256 content digest of the verified embedded catalog snapshot.
    #[must_use]
    pub const fn catalog_digest(&self) -> Sha256Digest {
        self.snapshot.snapshot().catalog_digest
    }

    /// Test-only borrow of the verified embedded [`VerifiedCatalogSnapshot`].
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn snapshot(&self) -> &VerifiedCatalogSnapshot {
        &self.snapshot
    }

    /// Test-only extraction of the verified embedded [`VerifiedCatalogSnapshot`].
    #[cfg(test)]
    #[must_use]
    pub(crate) fn into_snapshot(self) -> VerifiedCatalogSnapshot {
        self.snapshot
    }
}

/// Cryptographic verification context, authorized signer allowlists, evaluation clock, and
/// emergency age waivers supplied to [`import_offline_catalog_bundle`] and
/// [`import_and_promote_offline_catalog_bundle`].
pub struct OfflineBundleImportContext<'a> {
    /// Principals authorized to sign outer air-gapped catalog bundles.
    pub authorized_bundle_signers: &'a [AuthorizedSigner<'a>],
    /// Principals authorized to sign embedded catalog snapshots.
    pub authorized_catalog_signers: &'a [AuthorizedSigner<'a>],
    /// Active cryptographic verification policy context.
    pub crypto: &'a PatchCryptoContext<'a>,
    /// Evaluation UTC timestamp in seconds.
    pub now_secs: i64,
    /// Cryptographically verified per-artifact emergency release-age waivers.
    pub waivers: &'a [VerifiedEmergencyAgeWaiver],
}

impl core::fmt::Debug for OfflineBundleImportContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OfflineBundleImportContext")
            .field("bundle_signer_count", &self.authorized_bundle_signers.len())
            .field(
                "catalog_signer_count",
                &self.authorized_catalog_signers.len(),
            )
            .field("now_secs", &self.now_secs)
            .field("waiver_count", &self.waivers.len())
            .finish_non_exhaustive()
    }
}

/// Import and validate an air-gapped [`OfflineCatalogBundle`] against `channel_id` in the
/// authoritative channel map `channels`, enforcing hierarchy validity, tenant isolation,
/// authorized outer bundle and embedded snapshot co-signatures **before** state-dependent channel,
/// digest, sequence rollback, and expiry checks, monotonic anti-rollback sequence
/// (`bundle.catalog_sequence > channel.pinned_catalog_sequence()` and
/// `bundle.catalog_sequence >= effective ancestor sequence floor`), bundle and snapshot
/// freshness/expiry, recomputed digest matching, snapshot and ancestor-inclusive channel
/// revocation monotonicity (admitting signed `artifact.revoked == true` tombstones while rejecting
/// attempted un-revocation of artifacts revoked in `channel_id` or any ancestor), and the
/// mandatory release-age gate on every non-revoked artifact (supporting distinct per-artifact
/// emergency waivers in `context.waivers`).
///
/// Fails closed if `channel_id` or any ancestor pins a durable revocation archive checkpoint; use
/// [`import_offline_catalog_bundle_with_archive`] when backed by a [`DurableRevocationArchive`].
///
/// To import and immediately promote + cascade revocations and sequence floors atomically, use
/// [`import_and_promote_offline_catalog_bundle`].
///
/// # Errors
///
/// Returns [`PatchError`] on inconsistent channel maps, invalid hierarchy, missing channel,
/// missing or invalid revocation archive, signature failure, unauthorized signer, digest mismatch,
/// tenant mismatch, bundle/snapshot sequence mismatch, sequence rollback, future/expired metadata,
/// duplicate waivers, attempted un-revocation of a revoked artifact, or release-age gate failure.
pub fn import_offline_catalog_bundle(
    expected_tenant: &TenantId,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    bundle: OfflineCatalogBundle,
    context: &OfflineBundleImportContext<'_>,
) -> Result<ImportedOfflineCatalog, PatchError> {
    import_offline_catalog_bundle_with_archive(
        expected_tenant,
        channels,
        channel_id,
        bundle,
        context,
        None,
    )
}

/// Import and validate an air-gapped [`OfflineCatalogBundle`] against `channel_id` while
/// consulting an optional [`DurableRevocationArchive`] whenever `channel_id` or any ancestor pins
/// an archived revocation checkpoint.
///
/// Cryptographic verification of the outer bundle co-signature and embedded snapshot co-signature
/// runs strictly **before** target-channel matching and channel-state-dependent existence, tenant,
/// quarantine, digest, sequence-rollback, revocation-archive, and expiration checks so forged
/// bundles cannot probe channel state, tenant ownership, quarantine status, or sequence floors via
/// state errors. Immediately after authentication succeeds, `bundle.target_channel_id` is checked
/// against `channel_id` before any channel lookup or revocation-archive read so cross-channel
/// bundle confusion fails closed immediately as [`PatchError::OfflineBundleChannelMismatch`].
///
/// # Errors
///
/// Returns [`PatchError`] on inconsistent channel maps, invalid target-channel identifier,
/// signature failure, unauthorized signer, invalid hierarchy, missing channel, revocation archive
/// failure, tenant mismatch, channel quarantine, digest mismatch, bundle/snapshot sequence
/// mismatch, sequence rollback, future/expired metadata, duplicate waivers, attempted
/// un-revocation of a revoked artifact, or release-age gate failure.
pub fn import_offline_catalog_bundle_with_archive(
    expected_tenant: &TenantId,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    bundle: OfflineCatalogBundle,
    context: &OfflineBundleImportContext<'_>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<ImportedOfflineCatalog, PatchError> {
    if !is_valid_catalog_id(&bundle.target_channel_id) {
        return Err(PatchError::InvalidField {
            field: "target_channel_id",
        });
    }

    // Authenticate outer bundle and embedded snapshot signatures BEFORE channel lookup, ancestry/
    // archive reads, tenant ownership, quarantine, digest, sequence-rollback, and expiration
    // checks so forged bundles fail authentication instead of disclosing channel or tenant state.
    let bundle_payload = encode_offline_bundle_payload(
        expected_tenant,
        &bundle.target_channel_id,
        &bundle.snapshot.snapshot_id,
        bundle.catalog_sequence,
        bundle.expires_at_secs,
        &bundle.declared_catalog_digest,
        &bundle.bundle_signer_id,
    )?;
    let bundle_policy_decision = verify_signed_payload(SignedPayloadVerification {
        expected_tenant,
        signer_id: &bundle.bundle_signer_id,
        expected_purpose: SignerPurpose::OfflineBundle,
        expected_payload: &bundle_payload,
        expected_domain: SignatureDomain::PatchOfflineBundle,
        envelope: &bundle.bundle_envelope,
        authorized_signers: context.authorized_bundle_signers,
        crypto: context.crypto,
    })?;

    let verified_snapshot = VerifiedCatalogSnapshot::verify(
        bundle.snapshot,
        &bundle.snapshot_envelope,
        context.authorized_catalog_signers,
        context.crypto,
    )?;
    let snap = verified_snapshot.snapshot();

    if bundle.target_channel_id != channel_id {
        return Err(PatchError::OfflineBundleChannelMismatch {
            bundle_channel_id: bundle.target_channel_id,
            target_channel_id: channel_id.to_owned(),
        });
    }

    let ancestry = resolve_channel_ancestry_with_archive(channels, channel_id, revocation_archive)?;
    let Some(channel) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };
    if channel.tenant_id != *expected_tenant || snap.tenant_id != *expected_tenant {
        return Err(PatchError::TenantMismatch);
    }
    if ancestry.effective_quarantined {
        return Err(PatchError::ChannelRevocationQuarantined {
            channel_id: channel_id.to_owned(),
        });
    }

    if bundle.declared_catalog_digest != snap.catalog_digest {
        return Err(PatchError::CatalogDigestMismatch);
    }
    if bundle.catalog_sequence == 0 || bundle.catalog_sequence != snap.catalog_sequence {
        return Err(PatchError::OfflineBundleSequenceMismatch {
            bundle_sequence: bundle.catalog_sequence,
            snapshot_sequence: snap.catalog_sequence,
        });
    }
    if bundle.catalog_sequence <= channel.pinned_catalog_sequence
        || bundle.catalog_sequence < ancestry.ancestor_sequence_floor
    {
        return Err(PatchError::CatalogSequenceRollback {
            current_sequence: channel
                .pinned_catalog_sequence
                .max(ancestry.ancestor_sequence_floor),
            candidate_sequence: bundle.catalog_sequence,
        });
    }
    if bundle.expires_at_secs <= snap.created_at_secs
        || bundle.expires_at_secs > snap.expires_at_secs
    {
        return Err(PatchError::InvalidField {
            field: "expires_at_secs",
        });
    }
    if context.now_secs >= bundle.expires_at_secs {
        return Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: snap.snapshot_id.clone(),
        });
    }
    snap.validate_freshness(context.now_secs)?;
    check_sequence_digest_binding(&ancestry, bundle.catalog_sequence, snap.catalog_digest)?;
    check_tenant_sequence_digest_consistency(
        channels,
        expected_tenant,
        bundle.catalog_sequence,
        snap.catalog_digest,
    )?;
    let waiver_index = index_verified_waivers(
        context.waivers,
        &channel.tenant_id,
        &channel.channel_id,
        &snap.snapshot_id,
        &snap.catalog_digest,
        context.now_secs,
    )?;

    let mut effective_revoked_digests = ancestry.effective_revoked_digests;
    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            if artifact.published_at_secs > context.now_secs {
                return Err(PatchError::FuturePublicationTimestamp {
                    artifact_id: artifact.artifact_id.clone(),
                });
            }
            effective_revoked_digests.insert(artifact.content_digest);
        }
    }

    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            continue;
        }
        if ancestry.effective_revoked.contains(&artifact.artifact_id)
            || effective_revoked_digests.contains(&artifact.content_digest)
        {
            return Err(PatchError::ArtifactRevoked {
                artifact_id: artifact.artifact_id.clone(),
            });
        }
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: expected_tenant,
            channel_id: &channel.channel_id,
            snapshot_id: &snap.snapshot_id,
            catalog_digest: &snap.catalog_digest,
            artifact,
            channel_min_age_secs: channel.min_release_age_secs,
            now_secs: context.now_secs,
            waiver: waiver_index.get(artifact.artifact_id.as_str()).copied(),
        })?;
    }

    Ok(ImportedOfflineCatalog {
        target_channel_id: bundle.target_channel_id,
        bundle_expires_at_secs: bundle.expires_at_secs,
        snapshot: verified_snapshot,
        bundle_policy_decision,
    })
}

/// Promote the destination release channel cryptographically bound inside `imported` to its
/// verified embedded snapshot, cascading revocations and monotonic sequence watermarks to all
/// descendants.
///
/// Preserves both the signed offline bundle's destination channel binding and its authenticated
/// outer expiration deadline (`now_secs < imported.bundle_expires_at_secs()`) so an imported
/// witness cannot be replayed onto a different channel or promoted after the outer bundle expires.
///
/// # Security & Authorization Boundary
///
/// Although `imported` cryptographically binds `target_channel_id` under a tenant-authorized
/// [`super::SignerPurpose::OfflineBundle`] signer, callers remain responsible for enforcing
/// control-plane actor authentication and channel-promotion authorization before executing this
/// state transition (see [`super::promote_channel_pointer`]).
///
/// # Errors
///
/// Returns [`PatchError::CatalogSnapshotExpired`] if `now_secs >= imported.bundle_expires_at_secs()`
/// or any error from [`promote_channel_pointer_with_archive`] without mutating `channels` on
/// failure.
pub fn promote_imported_offline_catalog(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    imported: &ImportedOfflineCatalog,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
) -> Result<Vec<String>, PatchError> {
    promote_imported_offline_catalog_with_archive(channels, imported, now_secs, waivers, None)
}

/// Archive-aware variant of [`promote_imported_offline_catalog`] consulting an optional
/// [`DurableRevocationArchive`].
///
/// # Errors
///
/// Returns [`PatchError::CatalogSnapshotExpired`] if `now_secs >= imported.bundle_expires_at_secs()`
/// or any error from [`promote_channel_pointer_with_archive`] without mutating `channels` on
/// failure.
pub fn promote_imported_offline_catalog_with_archive(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    imported: &ImportedOfflineCatalog,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<Vec<String>, PatchError> {
    if now_secs >= imported.bundle_expires_at_secs {
        return Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: imported.snapshot_id().to_owned(),
        });
    }
    promote_channel_pointer_with_archive(
        channels,
        &imported.target_channel_id,
        &imported.snapshot,
        now_secs,
        waivers,
        revocation_archive,
    )
}

/// Evaluate patch eligibility against the verified snapshot and destination release channel bound
/// inside `imported`, enforcing the signed outer bundle deadline
/// (`context.now_secs < imported.bundle_expires_at_secs()`).
///
/// # Errors
///
/// Returns [`PatchError::CatalogSnapshotExpired`] if
/// `context.now_secs >= imported.bundle_expires_at_secs()` or any error from
/// [`evaluate_patch_eligibility_with_archive`].
pub fn evaluate_imported_offline_catalog_eligibility(
    imported: &ImportedOfflineCatalog,
    channels: &BTreeMap<String, ReleaseChannel>,
    endpoint: &EndpointPatchProfile,
    artifact_id: &str,
    context: &PatchEligibilityContext<'_>,
) -> Result<PatchEligibilityReport, PatchError> {
    evaluate_imported_offline_catalog_eligibility_with_archive(
        imported,
        channels,
        endpoint,
        artifact_id,
        context,
        None,
    )
}

/// Archive-aware variant of [`evaluate_imported_offline_catalog_eligibility`] consulting an
/// optional [`DurableRevocationArchive`].
///
/// # Errors
///
/// Returns [`PatchError::CatalogSnapshotExpired`] if
/// `context.now_secs >= imported.bundle_expires_at_secs()` or any error from
/// [`evaluate_patch_eligibility_with_archive`].
pub fn evaluate_imported_offline_catalog_eligibility_with_archive(
    imported: &ImportedOfflineCatalog,
    channels: &BTreeMap<String, ReleaseChannel>,
    endpoint: &EndpointPatchProfile,
    artifact_id: &str,
    context: &PatchEligibilityContext<'_>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<PatchEligibilityReport, PatchError> {
    if context.now_secs >= imported.bundle_expires_at_secs {
        return Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: imported.snapshot_id().to_owned(),
        });
    }
    evaluate_patch_eligibility_with_archive(
        &imported.snapshot,
        channels,
        &imported.target_channel_id,
        endpoint,
        artifact_id,
        context,
        revocation_archive,
    )
}

/// Atomically import an air-gapped [`OfflineCatalogBundle`] and promote `channel_id` inside
/// `channels`, cascading any signed revocations and monotonic sequence watermarks to all
/// descendant channels in the same tenant.
///
/// Returns both the [`ImportedOfflineCatalog`] witness and the sorted list of updated channel IDs.
///
/// # Errors
///
/// Returns any error from [`import_offline_catalog_bundle`] or [`promote_imported_offline_catalog`]
/// without mutating `channels` on failure.
pub fn import_and_promote_offline_catalog_bundle(
    expected_tenant: &TenantId,
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    bundle: OfflineCatalogBundle,
    context: &OfflineBundleImportContext<'_>,
) -> Result<(ImportedOfflineCatalog, Vec<String>), PatchError> {
    import_and_promote_offline_catalog_bundle_with_archive(
        expected_tenant,
        channels,
        channel_id,
        bundle,
        context,
        None,
    )
}

/// Archive-aware variant of [`import_and_promote_offline_catalog_bundle`] consulting an optional
/// [`DurableRevocationArchive`].
///
/// # Errors
///
/// Returns any error from [`import_offline_catalog_bundle_with_archive`] or
/// [`promote_imported_offline_catalog_with_archive`] without mutating `channels` on failure.
pub fn import_and_promote_offline_catalog_bundle_with_archive(
    expected_tenant: &TenantId,
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    bundle: OfflineCatalogBundle,
    context: &OfflineBundleImportContext<'_>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<(ImportedOfflineCatalog, Vec<String>), PatchError> {
    let imported = import_offline_catalog_bundle_with_archive(
        expected_tenant,
        channels,
        channel_id,
        bundle,
        context,
        revocation_archive,
    )?;
    let updated_channels = promote_imported_offline_catalog_with_archive(
        channels,
        &imported,
        context.now_secs,
        context.waivers,
        revocation_archive,
    )?;
    Ok((imported, updated_channels))
}
