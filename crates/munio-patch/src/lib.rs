//! Patch management bounded context for Munio.
//!
//! `munio-patch` owns immutable signed catalog snapshots, channel promotion and cascading
//! revocation, release-age gating, exclusions/pins, decision-not-to-patch records, patch SLA
//! tracking, the four-class recovery taxonomy, campaign revisions with nested rings and waves,
//! pause/halt epoch advancement, disconnected pause-receipt verification, cluster/VDI workload
//! guards, endpoint execution deduplication, and Evidence 0.2 / OCSF 1.10.0 reporting.
//!
//! Pure maintenance-window resolution, fit checking, overlap algebra, rational threshold
//! evaluation, cohort accounting, soak clocks, and device safety predicates are delegated
//! directly to `munio-kernel`.
//!
//! # Signed-Schema and Signer-Purpose Separation Invariant
//!
//! Each patch catalog, offline bundle, risk-decision, release-age waiver, pause-receipt,
//! reversal-fixture, and compliance-evidence payload binds its own dedicated
//! [`munio_crypto::registry::SignatureDomain`] tag in addition to explicit
//! [`catalog::SignerPurpose`] authorization binding on every [`catalog::AuthorizedSigner`] entry
//! and exact MCJ-1 canonical subject matching paired with distinct signed `"schema"` (or Evidence
//! `"schema_version"` + `"profile"`) discriminators:
//! - [`munio_crypto::registry::SignatureDomain::PatchCatalogSnapshot`]:
//!   - [`catalog::SignerPurpose::CatalogSnapshot`] -> `munio.patch.catalog-snapshot.v1`
//!     ([`catalog::VerifiedCatalogSnapshot`])
//! - [`munio_crypto::registry::SignatureDomain::PatchOfflineBundle`]:
//!   - [`catalog::SignerPurpose::OfflineBundle`] -> `munio.patch.offline-catalog-bundle.v1`
//!     ([`catalog::import_offline_catalog_bundle`])
//! - [`munio_crypto::registry::SignatureDomain::PatchEmergencyAgeWaiver`]:
//!   - [`catalog::SignerPurpose::EmergencyAgeWaiver`] -> `munio.patch.emergency-age-waiver.v1`
//!     ([`catalog::VerifiedEmergencyAgeWaiver`])
//! - [`munio_crypto::registry::SignatureDomain::PatchDecisionNotToPatch`]:
//!   - [`catalog::SignerPurpose::DecisionNotToPatch`] -> `munio.patch.decision-not-to-patch.v1`
//!     ([`catalog::VerifiedDecisionNotToPatch`])
//! - [`munio_crypto::registry::SignatureDomain::PatchPauseReceipt`]:
//!   - [`catalog::SignerPurpose::PauseReceipt`] -> `munio.patch.pause-receipt.v1`
//!     ([`campaign::VerifiedPauseReceipt`])
//! - [`munio_crypto::registry::SignatureDomain::PatchReversalFixture`]:
//!   - [`catalog::SignerPurpose::ReversalFixture`] -> `munio.patch.reversal-fixture.v1`
//!     ([`recovery::VerifiedReversalFixture`])
//! - [`munio_crypto::registry::SignatureDomain::Evidence`]:
//!   - [`catalog::SignerPurpose::ComplianceEvidence`] -> Evidence `0.2` `compliance-assessment`
//!     ([`campaign::emit_patch_compliance_evidence`])
//!
//! # Example: verifying a signed catalog snapshot and promoting a channel
//!
//! ```rust
//! use std::collections::{BTreeMap, BTreeSet};
//!
//! use munio_contracts::ids::{PrincipalId, TenantId};
//! use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
//! use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
//! use munio_crypto::roles::SignatureVerifier;
//! use munio_crypto::verify::{
//!     CoSignatureEnvelope, ComponentSignature, TrustedComponentKey,
//!     encode_signature_preimage, signature_context,
//! };
//! use munio_patch::catalog::{
//!     ArtifactEntry, AuthorizedSigner, CatalogSnapshot, PatchCryptoContext, ReleaseChannel,
//!     SignerPurpose, UpdateKind, UpdateSeverity, VerifiedCatalogSnapshot,
//!     compute_catalog_snapshot_digest, encode_catalog_snapshot_payload, promote_channel_pointer,
//! };
//!
//! struct ExampleVerifier;
//!
//! impl ExampleVerifier {
//!     fn sign(alg: &str, pk: &[u8], preimage: &[u8], ctx: Option<&[u8]>) -> Result<Vec<u8>, DigestError> {
//!         let mut buf = Vec::new();
//!         buf.extend_from_slice(alg.as_bytes());
//!         buf.push(0);
//!         buf.extend_from_slice(pk);
//!         buf.push(0);
//!         if let Some(c) = ctx {
//!             buf.push(1);
//!             buf.extend_from_slice(c);
//!         } else {
//!             buf.push(0);
//!         }
//!         buf.push(0);
//!         buf.extend_from_slice(preimage);
//!         Ok(try_sha512(&buf)?.as_bytes().to_vec())
//!     }
//! }
//!
//! impl SignatureVerifier for ExampleVerifier {
//!     fn verify_component(
//!         &self,
//!         algorithm: &str,
//!         public_key: &[u8],
//!         message: &[u8],
//!         context: Option<&[u8]>,
//!         signature: &[u8],
//!     ) -> bool {
//!         Self::sign(algorithm, public_key, message, context)
//!             .is_ok_and(|expected| expected == signature)
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tenant = TenantId::from_bytes([0x11; 16]);
//! let signer = PrincipalId::parse("svc:catalog-publisher")?;
//! let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
//! let keys: Vec<TrustedComponentKey> = suite
//!     .component_algorithms()
//!     .iter()
//!     .enumerate()
//!     .map(|(idx, alg)| TrustedComponentKey {
//!         algorithm: (*alg).to_owned(),
//!         key_id: format!("cat-{alg}-k{idx}"),
//!         public_key: vec![0x42_u8.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
//!     })
//!     .collect();
//!
//! let mut artifacts = BTreeMap::new();
//! artifacts.insert(
//!     String::from("pkg-sec-1"),
//!     ArtifactEntry {
//!         artifact_id: String::from("pkg-sec-1"),
//!         name: String::from("openssl-patch"),
//!         version: String::from("3.5.1"),
//!         kind: UpdateKind::OsPackage,
//!         severity: UpdateSeverity::Critical,
//!         content_digest: try_sha256(b"payload-bytes")?,
//!         published_at_secs: 1_700_000_000,
//!         release_age_policy_secs: 3_600,
//!         requires_reboot: false,
//!         applicable_os_families: BTreeSet::from([String::from("linux")]),
//!         dependencies: Vec::new(),
//!         supersedes: Vec::new(),
//!         revoked: false,
//!     },
//! );
//! let mut snapshot = CatalogSnapshot {
//!     snapshot_id: String::from("snap-1"),
//!     tenant_id: tenant.clone(),
//!     catalog_sequence: 1,
//!     catalog_digest: try_sha256(b"placeholder")?,
//!     created_at_secs: 1_700_000_000,
//!     expires_at_secs: 1_700_086_400,
//!     signer_id: signer.clone(),
//!     metadata_source: String::from("upstream-mirror"),
//!     artifacts,
//! };
//! snapshot.catalog_digest = compute_catalog_snapshot_digest(&snapshot)?;
//! let payload = encode_catalog_snapshot_payload(&snapshot)?;
//! let domain = SignatureDomain::PatchCatalogSnapshot;
//! let mut components = Vec::new();
//! for key in &keys {
//!     let preimage = encode_signature_preimage(domain, suite, &key.algorithm, &payload)?;
//!     let ctx = signature_context(domain, &key.algorithm)?;
//!     components.push(ComponentSignature {
//!         algorithm: key.algorithm.clone(),
//!         key_id: key.key_id.clone(),
//!         signature: ExampleVerifier::sign(&key.algorithm, &key.public_key, &preimage, ctx)?,
//!     });
//! }
//! let envelope = CoSignatureEnvelope {
//!     domain,
//!     suite,
//!     subject_sha256: try_sha256(&payload)?,
//!     subject_sha512: try_sha512(&payload)?,
//!     canonical_subject: payload,
//!     components,
//! };
//! let verifier = ExampleVerifier;
//! let crypto = PatchCryptoContext {
//!     profile: CryptoProfile::HybridDefenseInDepth,
//!     expected_suite: suite,
//!     profile_epoch: 0,
//!     selection: None,
//!     exception: None,
//!     expected_trust_root: None,
//!     observed_assurance_label: None,
//!     verifier: &verifier,
//! };
//! let authorized = [AuthorizedSigner {
//!     tenant_id: &tenant,
//!     principal_id: &signer,
//!     purpose: SignerPurpose::CatalogSnapshot,
//!     trusted_keys: &keys,
//! }];
//! let verified = VerifiedCatalogSnapshot::verify(snapshot, &envelope, &authorized, &crypto)?;
//!
//! let mut channels = BTreeMap::from([(
//!     String::from("prod"),
//!     ReleaseChannel::new("prod", tenant, 3_600)?,
//! )]);
//! let updated = promote_channel_pointer(&mut channels, "prod", &verified, 1_700_010_000, &[])?;
//! assert_eq!(updated, vec![String::from("prod")]);
//! assert_eq!(channels["prod"].pinned_catalog_sequence(), 1);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod campaign;
pub mod catalog;
pub mod error;
pub mod recovery;
