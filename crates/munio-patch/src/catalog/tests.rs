use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG, DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG,
    DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{Sha256DomainHasher, try_sha256_domain};
use munio_crypto::registry::SignatureDomain;

use crate::error::PatchError;

use super::decision::MAX_VERSION_CONTROL_RULE_TTL_SECS_I64;
use super::eligibility::{InstallabilityEval, evaluate_installability_iterative};
use super::snapshot::validate_dependency_depth;
use super::test_crypto::{
    DeterministicPatchVerifier, sign_envelope, signer_keys, test_crypto_context,
};
use super::*;

fn tenant() -> TenantId {
    TenantId::from_bytes([0x10; 16])
}

fn principal(name: &str) -> Result<PrincipalId, PatchError> {
    PrincipalId::parse(name).map_err(|_| PatchError::InvalidField { field: "principal" })
}

fn sample_artifact(
    id: &str,
    name: &str,
    version: &str,
    published: i64,
) -> Result<ArtifactEntry, PatchError> {
    Ok(ArtifactEntry {
        artifact_id: String::from(id),
        name: String::from(name),
        version: String::from(version),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Critical,
        content_digest: munio_crypto::digest::try_sha256(
            format!("{id}\0{name}\0{version}").as_bytes(),
        )?,
        published_at_secs: published,
        release_age_policy_secs: 3600,
        requires_reboot: true,
        applicable_os_families: BTreeSet::from([String::from("linux-debian")]),
        dependencies: Vec::new(),
        supersedes: Vec::new(),
        revoked: false,
    })
}

fn build_snapshot(artifacts: Vec<ArtifactEntry>) -> Result<CatalogSnapshot, PatchError> {
    let mut map = BTreeMap::new();
    for art in artifacts {
        map.insert(art.artifact_id.clone(), art);
    }
    let mut snap = CatalogSnapshot {
        snapshot_id: String::from("snap-2026-12-01"),
        tenant_id: tenant(),
        catalog_sequence: 1,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: 10_000,
        expires_at_secs: 1_000_000,
        signer_id: principal("catalog-signer")?,
        metadata_source: String::from("signed-mirror"),
        artifacts: map,
    };
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    Ok(snap)
}

fn verify_snapshot(snap: CatalogSnapshot) -> Result<VerifiedCatalogSnapshot, PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys = signer_keys("catalog", 0x11);
    let signer_id = snap.signer_id.clone();
    let t = snap.tenant_id.clone();
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let payload = encode_catalog_snapshot_payload(&snap)?;
    let env = sign_envelope(SignatureDomain::PatchCatalogSnapshot, payload, &keys)?;
    VerifiedCatalogSnapshot::verify(snap, &env, &authorized, &crypto)
}

fn verify_waiver(waiver: EmergencyAgeWaiver) -> Result<VerifiedEmergencyAgeWaiver, PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys_a = signer_keys("approver-a", 0x21);
    let keys_b = signer_keys("approver-b", 0x31);
    let a_id = waiver.approver_a.clone();
    let b_id = waiver.approver_b.clone();
    let t = waiver.tenant_id.clone();
    let authorized = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &a_id,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &b_id,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_b,
        },
    ];
    let payload = encode_emergency_waiver_payload(&waiver)?;
    let env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        payload.clone(),
        &keys_a,
    )?;
    let env_b = sign_envelope(SignatureDomain::PatchEmergencyAgeWaiver, payload, &keys_b)?;
    VerifiedEmergencyAgeWaiver::verify(waiver, &env_a, &env_b, &authorized, &crypto)
}

fn verify_decision(decision: DecisionNotToPatch) -> Result<VerifiedDecisionNotToPatch, PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys = signer_keys("risk-owner", 0x41);
    let owner_id = decision.owner.clone();
    let t = decision.tenant_id.clone();
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &owner_id,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &keys,
    }];
    let payload = encode_decision_not_to_patch_payload(&decision)?;
    let env = sign_envelope(SignatureDomain::PatchDecisionNotToPatch, payload, &keys)?;
    VerifiedDecisionNotToPatch::verify(decision, &env, &authorized, &crypto)
}

#[test]
fn snapshot_crypto_verification_and_dual_approver_waiver_fail_closed() -> Result<(), PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    assert!(format!("{crypto:?}").contains("PatchCryptoContext"));

    let mut art = sample_artifact("pkg-openssl-3.2.1", "openssl", "3.2.1", 10_000)?;
    art.kind = UpdateKind::ThirdPartyApp;
    art.severity = UpdateSeverity::Important;
    let snap = build_snapshot(vec![art.clone()])?;
    assert_eq!(snap.validate_structure(), Ok(()));

    // Tampered digest fails closed.
    let mut tampered_digest = snap.clone();
    tampered_digest.catalog_digest = Sha256Digest::from_bytes([0xff; 32]);
    assert_eq!(
        tampered_digest.validate_structure(),
        Err(PatchError::CatalogSnapshotDigestMismatch)
    );

    // Unauthorized signer, cross-tenant signer, duplicate signer, tampered payload, and corrupted signature fail closed.
    let t = tenant();
    let foreign_t = TenantId::from_bytes([0x88; 16]);
    let keys = signer_keys("catalog", 0x11);
    let payload = encode_catalog_snapshot_payload(&snap)?;
    let env = sign_envelope(SignatureDomain::PatchCatalogSnapshot, payload, &keys)?;
    let other_signer = principal("other-signer")?;
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &other_signer,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &snap.signer_id,
                purpose: SignerPurpose::OfflineBundle,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &env,
            &[AuthorizedSigner {
                tenant_id: &foreign_t,
                principal_id: &snap.signer_id,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &env,
            &[
                AuthorizedSigner {
                    tenant_id: &t,
                    principal_id: &snap.signer_id,
                    purpose: SignerPurpose::CatalogSnapshot,
                    trusted_keys: &keys,
                },
                AuthorizedSigner {
                    tenant_id: &t,
                    principal_id: &snap.signer_id,
                    purpose: SignerPurpose::CatalogSnapshot,
                    trusted_keys: &keys,
                },
            ],
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &snap.signer_id,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &[],
            }],
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );

    let mut wrong_payload_env = env.clone();
    wrong_payload_env.canonical_subject.push(b' ');
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &wrong_payload_env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &snap.signer_id,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );

    let mut bad_sig_env = env.clone();
    if let Some(first) = bad_sig_env.components.first_mut() {
        first.signature[0] ^= 0xff;
    }
    assert!(matches!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &bad_sig_env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &snap.signer_id,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::CryptoPolicy(_))
    ));

    let verified = VerifiedCatalogSnapshot::verify(
        snap.clone(),
        &env,
        &[AuthorizedSigner {
            tenant_id: &t,
            principal_id: &snap.signer_id,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &keys,
        }],
        &crypto,
    )?;
    assert_eq!(verified.snapshot().snapshot_id, "snap-2026-12-01");
    assert_eq!(
        verified.policy_decision().profile,
        CryptoProfile::HybridDefenseInDepth
    );
    assert_eq!(verified.into_snapshot().snapshot_id, "snap-2026-12-01");

    // Structural validation rejects blank snapshot_id, blank metadata_source, empty map, bad entries.
    let mut blank_id = snap.clone();
    blank_id.snapshot_id = String::from(" ");
    assert_eq!(
        blank_id.validate_structure(),
        Err(PatchError::InvalidField {
            field: "snapshot_id"
        })
    );
    let mut blank_src = snap.clone();
    blank_src.metadata_source = String::new();
    assert_eq!(
        blank_src.validate_structure(),
        Err(PatchError::InvalidField {
            field: "metadata_source"
        })
    );
    let mut empty_snap = snap.clone();
    empty_snap.artifacts.clear();
    assert_eq!(
        empty_snap.validate_structure(),
        Err(PatchError::EmptyCatalogSnapshot)
    );
    let snap_id = snap.snapshot_id.clone();
    let snap_digest = snap.catalog_digest;
    let mut bad_entry = snap;
    bad_entry
        .artifacts
        .insert(String::from("wrong-key"), art.clone());
    assert_eq!(
        bad_entry.validate_structure(),
        Err(PatchError::InvalidField {
            field: "artifact_entry"
        })
    );

    // Release age gate & dual-approver emergency waiver checks.
    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 9_999,
            waiver: None,
        }),
        Err(PatchError::FuturePublicationTimestamp {
            artifact_id: String::from("pkg-openssl-3.2.1")
        })
    );
    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 17_199,
            waiver: None,
        }),
        Err(PatchError::ReleaseAgeNotMet {
            artifact_id: String::from("pkg-openssl-3.2.1"),
            observed_age_secs: 7_199,
            required_age_secs: 7_200,
        })
    );
    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 17_200,
            waiver: None,
        }),
        Ok(())
    );

    let waiver = EmergencyAgeWaiver {
        tenant_id: tenant(),
        channel_id: String::from("canary"),
        snapshot_id: snap_id.clone(),
        catalog_digest: snap_digest,
        artifact_id: String::from("pkg-openssl-3.2.1"),
        content_digest: art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("Zero-day active exploitation"),
        issued_at_secs: 10_000,
        expires_at_secs: 15_000,
    };
    let verified_waiver = verify_waiver(waiver.clone())?;
    assert_eq!(verified_waiver.waiver().channel_id, "canary");
    let (da, db) = verified_waiver.policy_decisions();
    assert_eq!(da.profile, db.profile);

    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 10_000,
            waiver: Some(&verified_waiver),
        }),
        Ok(())
    );
    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 14_999,
            waiver: Some(&verified_waiver),
        }),
        Ok(())
    );
    // Wrong tenant, wrong channel, wrong snapshot_id, wrong catalog_digest, wrong artifact,
    // wrong content_digest, not-yet-valid, or expired waiver fail closed.
    assert_eq!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &TenantId::from_bytes([0x99; 16]),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::TenantMismatch)
    );
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "prod",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: "other-snap",
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &Sha256Digest::from_bytes([0xee; 32]),
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    let other_art = sample_artifact("pkg-other", "other", "1.0", 10_000)?;
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &other_art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    let mut diff_digest_art = art.clone();
    diff_digest_art.content_digest = Sha256Digest::from_bytes([0xbb; 32]);
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &diff_digest_art,
            channel_min_age_secs: 7200,
            now_secs: 10_500,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    let early_art = sample_artifact("pkg-openssl-3.2.1", "openssl", "3.2.1", 9_000)?;
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &early_art,
            channel_min_age_secs: 7200,
            now_secs: 9_999,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    assert!(matches!(
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &tenant(),
            channel_id: "canary",
            snapshot_id: &snap_id,
            catalog_digest: &snap_digest,
            artifact: &art,
            channel_min_age_secs: 7200,
            now_secs: 15_000,
            waiver: Some(&verified_waiver),
        }),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    // Bounded TTL checks at exact boundary: MAX_EMERGENCY_WAIVER_TTL_SECS allowed, +1 rejected.
    let max_ttl_secs =
        i64::try_from(MAX_EMERGENCY_WAIVER_TTL_SECS).map_err(|_| PatchError::InvalidField {
            field: "max_emergency_waiver_ttl_secs",
        })?;
    let mut exact_ttl = waiver.clone();
    exact_ttl.expires_at_secs = exact_ttl.issued_at_secs + max_ttl_secs;
    assert!(verify_waiver(exact_ttl).is_ok());

    let mut over_ttl = waiver.clone();
    over_ttl.expires_at_secs = over_ttl.issued_at_secs + max_ttl_secs + 1;
    assert!(matches!(
        verify_waiver(over_ttl),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let mut non_positive_ttl = waiver.clone();
    non_positive_ttl.expires_at_secs = non_positive_ttl.issued_at_secs;
    assert!(matches!(
        verify_waiver(non_positive_ttl),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let mut blank_snap_id_waiver = waiver.clone();
    blank_snap_id_waiver.snapshot_id = String::from(" ");
    assert!(matches!(
        verify_waiver(blank_snap_id_waiver),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    // Same principal or shared keys rejected at waiver verification.
    let mut same_approver = waiver.clone();
    same_approver.approver_b = same_approver.approver_a.clone();
    let keys_a = signer_keys("approver-a", 0x21);
    let p_same = encode_emergency_waiver_payload(&same_approver)?;
    let e_same = sign_envelope(SignatureDomain::PatchEmergencyAgeWaiver, p_same, &keys_a)?;
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(
            same_approver,
            &e_same,
            &e_same,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &waiver.approver_a,
                purpose: SignerPurpose::EmergencyAgeWaiver,
                trusted_keys: &keys_a,
            }],
            &crypto,
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let shared_keys = signer_keys("shared", 0x55);
    let p_w = encode_emergency_waiver_payload(&waiver)?;
    let e_w = sign_envelope(SignatureDomain::PatchEmergencyAgeWaiver, p_w, &shared_keys)?;
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(
            waiver.clone(),
            &e_w,
            &e_w,
            &[
                AuthorizedSigner {
                    tenant_id: &t,
                    principal_id: &waiver.approver_a,
                    purpose: SignerPurpose::EmergencyAgeWaiver,
                    trusted_keys: &shared_keys,
                },
                AuthorizedSigner {
                    tenant_id: &t,
                    principal_id: &waiver.approver_b,
                    purpose: SignerPurpose::EmergencyAgeWaiver,
                    trusted_keys: &shared_keys,
                },
            ],
            &crypto,
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let mut blank_just = waiver;
    blank_just.justification = String::from(" ");
    assert!(matches!(
        verify_waiver(blank_just),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    Ok(())
}

#[test]
fn channel_promotion_and_cascading_revocation_work_across_hierarchy() -> Result<(), PatchError> {
    let mut art = sample_artifact("pkg-kernel-6.12", "linux-image", "6.12.1", 10_000)?;
    art.kind = UpdateKind::Firmware;
    art.severity = UpdateSeverity::Moderate;
    let snap = verify_snapshot(build_snapshot(vec![art])?)?;
    assert_eq!(
        ReleaseChannel::new(" ", tenant(), 3600),
        Err(PatchError::InvalidField {
            field: "channel_id"
        })
    );

    let root_ch = ReleaseChannel::new("canary", tenant(), 3600)?;
    assert_eq!(
        ReleaseChannel::new_child(" ", &root_ch, 3600),
        Err(PatchError::InvalidField {
            field: "channel_id"
        })
    );
    assert_eq!(
        ReleaseChannel::new_child("canary", &root_ch, 3600),
        Err(PatchError::InvalidField {
            field: "channel_id"
        })
    );

    assert_eq!(root_ch.channel_id(), "canary");
    assert_eq!(root_ch.tenant_id(), &tenant());
    assert_eq!(root_ch.min_release_age_secs(), 3600);
    assert_eq!(root_ch.parent_channel_id(), None);
    assert_eq!(root_ch.inherited_sequence_floor(), 0);
    assert_eq!(root_ch.effective_sequence_floor(), 0);
    assert!(root_ch.revoked_artifacts().is_empty());

    let mut single_map = BTreeMap::from([(String::from("canary"), root_ch)]);
    assert!(matches!(
        promote_channel_pointer(&mut single_map, "canary", &snap, 11_000, &[]),
        Err(PatchError::ReleaseAgeNotMet { .. })
    ));
    assert_eq!(single_map["canary"].pinned_snapshot_id(), "");
    assert_eq!(single_map["canary"].pinned_catalog_digest(), None);
    assert_eq!(single_map["canary"].pinned_catalog_sequence(), 0);

    let updated = promote_channel_pointer(&mut single_map, "canary", &snap, 13_600, &[])?;
    assert_eq!(updated, vec!["canary"]);
    assert_eq!(single_map["canary"].pinned_snapshot_id(), "snap-2026-12-01");
    assert_eq!(
        single_map["canary"].pinned_catalog_digest(),
        Some(snap.snapshot().catalog_digest)
    );
    assert_eq!(single_map["canary"].pinned_catalog_sequence(), 1);

    // Replaying the same or lower sequence fails closed as rollback.
    assert_eq!(
        promote_channel_pointer(&mut single_map, "canary", &snap, 14_000, &[]),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 1,
            candidate_sequence: 1,
        })
    );

    let mut other_map = BTreeMap::from([(
        String::from("canary"),
        ReleaseChannel::new("canary", TenantId::from_bytes([0x99; 16]), 3600)?,
    )]);
    assert_eq!(
        promote_channel_pointer(&mut other_map, "canary", &snap, 20_000, &[]),
        Err(PatchError::TenantMismatch)
    );

    // Valid acyclic hierarchy: canary -> broad -> prod.
    let mut channels = BTreeMap::new();
    let canary = ReleaseChannel::new("canary", tenant(), 3600)?;
    let broad = ReleaseChannel::new_child("broad", &canary, 7200)?;
    let prod = ReleaseChannel::new_child("prod", &broad, 86_400)?;
    assert_eq!(prod.parent_channel_id(), Some("broad"));
    channels.insert(canary.channel_id().to_owned(), canary);
    channels.insert(broad.channel_id().to_owned(), broad);
    channels.insert(prod.channel_id().to_owned(), prod);
    promote_channel_pointer(&mut channels, "canary", &snap, 13_600, &[])?;
    promote_channel_pointer(&mut channels, "broad", &snap, 20_000, &[])?;

    // Inconsistent map key != channel.channel_id fails closed before mutating any channel.
    let mut bad_channels = channels.clone();
    bad_channels.insert(
        String::from("mismatched-key"),
        ReleaseChannel::new("actual-channel-id", tenant(), 0)?,
    );
    assert_eq!(
        cascade_revocation(&mut bad_channels, "canary", "pkg-kernel-6.12"),
        Err(PatchError::ChannelMapInconsistent {
            map_key: String::from("mismatched-key"),
            channel_id: String::from("actual-channel-id"),
        })
    );
    assert!(bad_channels["canary"].revoked_artifacts().is_empty());

    // Cross-tenant child pointing into another tenant's hierarchy fails closed before mutating.
    let mut cross_tenant_channels = channels.clone();
    cross_tenant_channels.insert(
        String::from("foreign"),
        ReleaseChannel {
            channel_id: String::from("foreign"),
            tenant_id: TenantId::from_bytes([0x77; 16]),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: Some(String::from("canary")),
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: false,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
    );
    assert_eq!(
        cascade_revocation(&mut cross_tenant_channels, "canary", "pkg-kernel-6.12"),
        Err(PatchError::TenantMismatch)
    );
    assert!(
        cross_tenant_channels["canary"]
            .revoked_artifacts()
            .is_empty()
    );

    // Cyclic hierarchy fails closed before mutating any channel.
    let mut cyclic_channels = channels.clone();
    if let Some(c) = cyclic_channels.get_mut("canary") {
        c.parent_channel_id = Some(String::from("prod"));
    }
    assert!(matches!(
        cascade_revocation(&mut cyclic_channels, "canary", "pkg-kernel-6.12"),
        Err(PatchError::ChannelHierarchyInvalid { .. })
    ));
    assert!(cyclic_channels["canary"].revoked_artifacts().is_empty());

    // Unrelated foreign-tenant root channel does not block valid tenant cascade.
    channels.insert(
        String::from("foreign-root"),
        ReleaseChannel::new("foreign-root", TenantId::from_bytes([0x77; 16]), 0)?,
    );
    let affected = cascade_revocation(&mut channels, "canary", "pkg-kernel-6.12")?;
    assert_eq!(affected, vec!["broad", "canary", "prod"]);
    assert!(
        channels["prod"]
            .revoked_artifacts()
            .contains("pkg-kernel-6.12")
    );
    assert!(
        !channels["foreign-root"]
            .revoked_artifacts()
            .contains("pkg-kernel-6.12")
    );

    assert_eq!(
        promote_channel_pointer(&mut channels, "prod", &snap, 200_000, &[]),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-kernel-6.12")
        })
    );

    assert_eq!(
        cascade_revocation(&mut channels, "canary", " "),
        Err(PatchError::InvalidField {
            field: "artifact_id"
        })
    );
    assert_eq!(
        cascade_revocation(&mut channels, "missing", "pkg-1"),
        Err(PatchError::ChannelNotFound {
            channel_id: String::from("missing")
        })
    );
    Ok(())
}

#[test]
fn eligibility_enforces_pinned_snapshot_and_recursive_dependency_closure() -> Result<(), PatchError>
{
    let mut art_old = sample_artifact("pkg-app-1.0", "app", "1.0", 1_000)?;
    art_old.dependencies.push(String::from("dep-lib-2.0"));
    let mut art_new = sample_artifact("pkg-app-2.0", "app", "2.0", 2_000)?;
    art_new.supersedes.push(String::from("pkg-app-1.0"));
    art_new.kind = UpdateKind::Driver;
    art_new.severity = UpdateSeverity::Low;

    // Transitive dependency chain: pkg-chain -> dep-mid -> dep-revoked / dep-wrong-os / dep-young.
    let mut dep_revoked = sample_artifact("dep-revoked", "revlib", "1.0", 1_000)?;
    dep_revoked.revoked = true;
    let mut dep_wrong_os = sample_artifact("dep-wrong-os", "winlib", "1.0", 1_000)?;
    dep_wrong_os.applicable_os_families = BTreeSet::from([String::from("windows-server")]);
    let mut dep_young = sample_artifact("dep-young", "younglib", "1.0", 19_000)?;
    dep_young.release_age_policy_secs = 5_000;
    let mut dep_mid = sample_artifact("dep-mid", "midlib", "1.0", 1_000)?;
    dep_mid.dependencies.push(String::from("dep-revoked"));
    let mut pkg_chain = sample_artifact("pkg-chain", "chain", "1.0", 1_000)?;
    pkg_chain.dependencies.push(String::from("dep-mid"));
    let mut pkg_os_dep = sample_artifact("pkg-os-dep", "osdep", "1.0", 1_000)?;
    pkg_os_dep.dependencies.push(String::from("dep-wrong-os"));
    let mut pkg_young_dep = sample_artifact("pkg-young-dep", "youngdep", "1.0", 1_000)?;
    pkg_young_dep.dependencies.push(String::from("dep-young"));
    let mut cyc_a = sample_artifact("cyc-a", "cyca", "1.0", 1_000)?;
    cyc_a.dependencies.push(String::from("cyc-b"));
    let mut cyc_b = sample_artifact("cyc-b", "cycb", "1.0", 1_000)?;
    cyc_b.dependencies.push(String::from("cyc-a"));
    let mut dep_ok = sample_artifact("dep-ok", "oklib", "1.0", 1_000)?;
    dep_ok.kind = UpdateKind::SecurityDefinition;
    let mut pkg_ok_chain = sample_artifact("pkg-ok-chain", "okchain", "1.0", 1_000)?;
    pkg_ok_chain.dependencies.push(String::from("dep-ok"));

    let snap = verify_snapshot(build_snapshot(vec![
        art_old,
        art_new,
        dep_revoked,
        dep_wrong_os,
        dep_young,
        dep_mid,
        pkg_chain,
        pkg_os_dep,
        pkg_young_dep,
        cyc_a,
        cyc_b,
        dep_ok,
        pkg_ok_chain,
    ])?)?;

    let mut ch = ReleaseChannel {
        channel_id: String::from("prod"),
        tenant_id: tenant(),
        pinned_snapshot_id: String::from("snap-other"),
        pinned_catalog_digest: Some(snap.snapshot().catalog_digest),
        pinned_catalog_sequence: 1,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 3600,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::new(),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("ward:icu"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    // Snapshot not pinned to channel fails closed.
    let ch_map = BTreeMap::from([(String::from("prod"), ch.clone())]);
    assert_eq!(
        evaluate_patch_eligibility(
            &snap,
            &ch_map,
            "prod",
            &ep,
            "pkg-app-2.0",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 20_000,
            },
        ),
        Err(PatchError::SnapshotNotPinnedToChannel {
            snapshot_id: String::from("snap-2026-12-01"),
            pinned_snapshot_id: String::from("snap-other"),
        })
    );
    ch.pinned_snapshot_id = snap.snapshot().snapshot_id.clone();

    // Missing or mismatched pinned_catalog_digest fails closed against snapshot-id equivocation.
    let mut no_digest_ch = ch.clone();
    no_digest_ch.pinned_catalog_digest = None;
    let no_digest_map = BTreeMap::from([(String::from("prod"), no_digest_ch)]);
    assert_eq!(
        evaluate_patch_eligibility(
            &snap,
            &no_digest_map,
            "prod",
            &ep,
            "pkg-app-2.0",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 20_000,
            },
        ),
        Err(PatchError::SnapshotDigestNotPinnedToChannel)
    );
    let mut wrong_digest_ch = ch.clone();
    wrong_digest_ch.pinned_catalog_digest = Some(Sha256Digest::from_bytes([0xfe; 32]));
    let wrong_digest_map = BTreeMap::from([(String::from("prod"), wrong_digest_ch)]);
    assert_eq!(
        evaluate_patch_eligibility(
            &snap,
            &wrong_digest_map,
            "prod",
            &ep,
            "pkg-app-2.0",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 20_000,
            },
        ),
        Err(PatchError::SnapshotDigestNotPinnedToChannel)
    );

    let mut ch_map = BTreeMap::from([(String::from("prod"), ch)]);

    // Missing dependency, transitive revoked dependency, inapplicable OS dependency,
    // young dependency, dependency cycle, and valid dependency chain.
    let r_missing = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-1.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_missing.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        r_missing.installability,
        InstallabilityStatus::BlockedByMissingDependency {
            missing_dependency_id: String::from("dep-lib-2.0")
        }
    );

    let r_chain = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-chain",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_chain.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-mid"),
            root_cause_artifact_id: String::from("dep-revoked"),
            root_cause_kind: DependencyBlockKind::BlockedByRevocation,
        }
    );

    let r_os = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-os-dep",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_os.installability,
        InstallabilityStatus::BlockedByInapplicableDependency {
            dependency_id: String::from("dep-wrong-os"),
        }
    );

    let r_young = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-young-dep",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_young.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-young"),
            root_cause_artifact_id: String::from("dep-young"),
            root_cause_kind: DependencyBlockKind::BlockedByReleaseAge {
                observed_age_secs: 1_000,
                required_age_secs: 5_000,
            },
        }
    );

    let r_cyc = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "cyc-a",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_cyc.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("cyc-b"),
            root_cause_artifact_id: String::from("cyc-b"),
            root_cause_kind: DependencyBlockKind::BlockedByDependencyCycle {
                cycle_artifact_id: String::from("cyc-a"),
            },
        }
    );

    let r_ok_chain = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-ok-chain",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_ok_chain.installability, InstallabilityStatus::Installable);

    // Rules, verified decisions, applicability states, and revocation.
    let owner = principal("patch-owner")?;
    let excl = VersionControlRule {
        rule_id: String::from("excl-1"),
        tenant_id: tenant(),
        artifact_name: String::from("app"),
        kind: VersionControlKind::Exclusion,
        owner: owner.clone(),
        reason: String::from("Hold during audit"),
        expires_at_secs: 25_000,
    };
    let r_excl = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: std::slice::from_ref(&excl),
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_excl.installability,
        InstallabilityStatus::BlockedByExclusion {
            rule_id: String::from("excl-1")
        }
    );
    let r_after_exp = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[excl],
            decisions: &[],
            waivers: &[],
            now_secs: 25_000,
        },
    )?;
    assert_eq!(
        r_after_exp.installability,
        InstallabilityStatus::Installable
    );

    let block = VersionControlRule {
        rule_id: String::from("blk-1"),
        tenant_id: tenant(),
        artifact_name: String::from("app"),
        kind: VersionControlKind::Blocklist {
            blocked_version: String::from("2.0"),
        },
        owner: owner.clone(),
        reason: String::from("Known regression"),
        expires_at_secs: 30_000,
    };
    let r_blk = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[block],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_blk.installability,
        InstallabilityStatus::BlockedByBlocklist {
            rule_id: String::from("blk-1")
        }
    );

    let pin = VersionControlRule {
        rule_id: String::from("pin-1"),
        tenant_id: tenant(),
        artifact_name: String::from("app"),
        kind: VersionControlKind::Pin {
            pinned_version: String::from("1.9"),
        },
        owner: owner.clone(),
        reason: String::from("Vendor certified version"),
        expires_at_secs: 30_000,
    };
    let r_pin = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[pin],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_pin.installability,
        InstallabilityStatus::BlockedByPin {
            rule_id: String::from("pin-1"),
            pinned_version: String::from("1.9")
        }
    );

    let dec = verify_decision(DecisionNotToPatch {
        decision_id: String::from("dnp-001"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-app-2.0"),
        content_digest: snap.snapshot().artifacts["pkg-app-2.0"].content_digest,
        target_scope: String::from("ward:icu"),
        owner: owner.clone(),
        justification: String::from("Pending vendor clinical certification"),
        compensating_controls: String::from("Network micro-segmentation enforced"),
        issued_at_secs: 15_000,
        expires_at_secs: 30_000,
    })?;
    let wrong_digest_dec = verify_decision(DecisionNotToPatch {
        decision_id: String::from("dnp-wrong-digest"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-app-2.0"),
        content_digest: Sha256Digest::from_bytes([0xbb; 32]),
        target_scope: String::from("ward:icu"),
        owner,
        justification: String::from("Mismatched payload digest must not waive"),
        compensating_controls: String::from("Network micro-segmentation enforced"),
        issued_at_secs: 15_000,
        expires_at_secs: 30_000,
    })?;
    assert_eq!(
        dec.policy_decision().profile,
        CryptoProfile::HybridDefenseInDepth
    );
    assert!(matches!(
        dec.validate_active(14_999),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    assert_eq!(dec.validate_active(15_000), Ok(()));
    assert_eq!(dec.validate_active(20_000), Ok(()));
    assert!(matches!(
        dec.validate_active(30_000),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));

    let r_wrong_dnp = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[wrong_digest_dec],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_wrong_dnp.installability,
        InstallabilityStatus::Installable
    );

    let r_dnp = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[dec],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_dnp.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        r_dnp.installability,
        InstallabilityStatus::DeferredByDecisionNotToPatch {
            decision_id: String::from("dnp-001")
        }
    );

    ep.installed_artifacts.insert(String::from("pkg-app-2.0"));
    let r_inst = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_inst.applicability, ApplicabilityStatus::AlreadyInstalled);
    let r_sup = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-1.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_sup.applicability, ApplicabilityStatus::Superseded);

    ep.os_family = String::from("windows-server");
    let r_na = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(r_na.applicability, ApplicabilityStatus::NotApplicable);

    if let Some(rev_ch) = ch_map.get_mut("prod") {
        rev_ch.revoked_artifacts.insert(String::from("pkg-app-2.0"));
    }
    let r_rev = evaluate_patch_eligibility(
        &snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-app-2.0",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(
        r_rev.installability,
        InstallabilityStatus::BlockedByRevocation
    );
    Ok(())
}

#[test]
fn offline_bundle_import_and_scoped_sla_tracking() -> Result<(), PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let bundle_signer = principal("airgap-bundler")?;
    let bundle_keys = signer_keys("bundler", 0x61);
    let catalog_keys = signer_keys("catalog", 0x71);

    let art = sample_artifact("pkg-sec-1", "sec", "1.0", 1_000)?;
    let snap = build_snapshot(vec![art.clone()])?;
    let snap_payload = encode_catalog_snapshot_payload(&snap)?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        snap_payload,
        &catalog_keys,
    )?;
    let bundle_payload = encode_offline_bundle_payload(
        &tenant(),
        "airgap-prod",
        &snap.snapshot_id,
        snap.catalog_sequence,
        snap.expires_at_secs,
        &snap.catalog_digest,
        &bundle_signer,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        bundle_payload,
        &bundle_keys,
    )?;

    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("airgap-prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env,
        snapshot: snap.clone(),
    };

    let t = tenant();
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_catalog = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &catalog_keys,
    }];
    let airgap_ch = ReleaseChannel::new("airgap-prod", tenant(), 3600)?;
    let airgap_map = BTreeMap::from([(String::from("airgap-prod"), airgap_ch.clone())]);

    let imported = import_offline_catalog_bundle(
        &tenant(),
        &airgap_map,
        "airgap-prod",
        bundle.clone(),
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_catalog,
            crypto: &crypto,
            now_secs: 10_000,
            waivers: &[],
        },
    )?;
    assert_eq!(imported.snapshot().snapshot().snapshot_id, snap.snapshot_id);
    assert_eq!(
        imported.bundle_policy_decision().profile,
        CryptoProfile::HybridDefenseInDepth
    );
    assert_eq!(
        imported.into_snapshot().snapshot().snapshot_id,
        snap.snapshot_id
    );

    // Unsigned mutation of declared_catalog_digest is rejected by signature verification first.
    let mut bad_dig = bundle.clone();
    bad_dig.declared_catalog_digest = Sha256Digest::from_bytes([0xff; 32]);
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &airgap_map,
            "airgap-prod",
            bad_dig.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    // Re-signed bundle declaring a digest different from the embedded snapshot fails digest check.
    let bad_dig_payload = encode_offline_bundle_payload(
        &tenant(),
        "airgap-prod",
        &snap.snapshot_id,
        bad_dig.catalog_sequence,
        bad_dig.expires_at_secs,
        &bad_dig.declared_catalog_digest,
        &bundle_signer,
    )?;
    bad_dig.bundle_envelope = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        bad_dig_payload,
        &bundle_keys,
    )?;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &airgap_map,
            "airgap-prod",
            bad_dig,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogDigestMismatch)
    );

    // Signature verification runs before channel lookup and tenant checks: a bundle signed
    // for another tenant with no authorized signer for the caller tenant fails at signature
    // verification rather than disclosing channel metadata or tenant ownership.
    assert_eq!(
        import_offline_catalog_bundle(
            &TenantId::from_bytes([0x55; 16]),
            &airgap_map,
            "airgap-prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    let mut wrong_tenant_ch = airgap_ch.clone();
    wrong_tenant_ch.tenant_id = TenantId::from_bytes([0x55; 16]);
    let wrong_tenant_map = BTreeMap::from([(String::from("airgap-prod"), wrong_tenant_ch)]);
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &wrong_tenant_map,
            "airgap-prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::TenantMismatch)
    );

    // Channel-level revocation rejects offline bundle import when the bundle tries to
    // re-admit the revoked artifact with revoked == false.
    let mut ch_revoked = airgap_ch.clone();
    ch_revoked
        .revoked_artifacts
        .insert(String::from("pkg-sec-1"));
    let ch_revoked_map = BTreeMap::from([(String::from("airgap-prod"), ch_revoked)]);
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &ch_revoked_map,
            "airgap-prod",
            bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-sec-1")
        })
    );

    // Signed revocation tombstone (artifact.revoked == true) inside offline bundle is
    // admitted so air-gapped sites can ingest signed revocations and promote them to
    // record channel.revoked_artifacts.
    let mut rev_art = art.clone();
    rev_art.revoked = true;
    let rev_snap = build_snapshot(vec![rev_art])?;
    let rev_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&rev_snap)?,
        &catalog_keys,
    )?;
    let rev_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            "airgap-prod",
            &rev_snap.snapshot_id,
            rev_snap.catalog_sequence,
            rev_snap.expires_at_secs,
            &rev_snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let rev_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("airgap-prod"),
        catalog_sequence: rev_snap.catalog_sequence,
        expires_at_secs: rev_snap.expires_at_secs,
        declared_catalog_digest: rev_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: rev_bundle_env,
        snapshot_envelope: rev_snap_env,
        snapshot: rev_snap,
    };
    let mut promoted_map = BTreeMap::from([(String::from("airgap-prod"), airgap_ch)]);
    let (rev_imported, updated_channels) = import_and_promote_offline_catalog_bundle(
        &tenant(),
        &mut promoted_map,
        "airgap-prod",
        rev_bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_catalog,
            crypto: &crypto,
            now_secs: 10_000,
            waivers: &[],
        },
    )?;
    assert_eq!(updated_channels, vec!["airgap-prod"]);
    assert_eq!(
        rev_imported.snapshot().snapshot().snapshot_id,
        "snap-2026-12-01"
    );
    assert!(
        promoted_map["airgap-prod"]
            .revoked_artifacts()
            .contains("pkg-sec-1")
    );

    // SLA evaluation binds tenant_id and target_scope strictly.
    let ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let sla = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 86_400,
    };
    assert_eq!(sla.max_secs_for(UpdateSeverity::Important), 14 * 86_400);
    assert_eq!(sla.max_secs_for(UpdateSeverity::Moderate), 30 * 86_400);
    assert_eq!(sla.max_secs_for(UpdateSeverity::Low), 60 * 86_400);

    assert_eq!(
        evaluate_sla_status(&ep, &art, true, &sla, None, 1_000_000),
        Ok(PatchSlaStatus::Remediated)
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 86_400),
        Ok(PatchSlaStatus::WithinSla {
            remaining_secs: 6 * 86_400
        })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 6 * 86_400 - 1),
        Ok(PatchSlaStatus::WithinSla {
            remaining_secs: 86_400 + 1
        })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 6 * 86_400),
        Ok(PatchSlaStatus::ApproachingBreach {
            remaining_secs: 86_400
        })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 6 * 86_400 + 10),
        Ok(PatchSlaStatus::ApproachingBreach {
            remaining_secs: 86_400 - 10
        })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 7 * 86_400),
        Ok(PatchSlaStatus::ApproachingBreach { remaining_secs: 0 })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 7 * 86_400 + 1),
        Ok(PatchSlaStatus::Breached { overdue_secs: 1 })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 1_000 + 7 * 86_400 + 50),
        Ok(PatchSlaStatus::Breached { overdue_secs: 50 })
    );
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, None, 500),
        Err(PatchError::FuturePublicationTimestamp {
            artifact_id: String::from("pkg-sec-1")
        })
    );

    let dec = verify_decision(DecisionNotToPatch {
        decision_id: String::from("dnp-sla"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-sec-1"),
        content_digest: art.content_digest,
        target_scope: String::from("site:a"),
        owner: principal("ciso")?,
        justification: String::from("Risk accepted"),
        compensating_controls: String::from("WAF rule"),
        issued_at_secs: 1_000,
        expires_at_secs: 2_000_000,
    })?;
    assert_eq!(
        evaluate_sla_status(&ep, &art, false, &sla, Some(&dec), 1_000 + 10 * 86_400),
        Ok(PatchSlaStatus::WaivedUntilExpiry {
            decision_id: String::from("dnp-sla"),
            expires_at_secs: 2_000_000,
        })
    );

    // Mismatched artifact content_digest does NOT waive SLA breach.
    let mut altered_digest_art = art.clone();
    altered_digest_art.content_digest = Sha256Digest::from_bytes([0xcc; 32]);
    assert_eq!(
        evaluate_sla_status(
            &ep,
            &altered_digest_art,
            false,
            &sla,
            Some(&dec),
            1_000 + 7 * 86_400 + 50,
        ),
        Ok(PatchSlaStatus::Breached { overdue_secs: 50 })
    );

    // Wrong target scope does NOT waive SLA breach.
    let other_scope_ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("site:b"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    assert_eq!(
        evaluate_sla_status(
            &other_scope_ep,
            &art,
            false,
            &sla,
            Some(&dec),
            1_000 + 7 * 86_400 + 50,
        ),
        Ok(PatchSlaStatus::Breached { overdue_secs: 50 })
    );

    // Cross-tenant decision fails closed with TenantMismatch.
    let foreign_ep = EndpointPatchProfile {
        tenant_id: TenantId::from_bytes([0xee; 16]),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    assert_eq!(
        evaluate_sla_status(&foreign_ep, &art, false, &sla, Some(&dec), 1_000 + 10_000),
        Err(PatchError::TenantMismatch)
    );
    Ok(())
}

#[test]
fn rule_and_decision_validation_rejects_blank_fields() -> Result<(), PatchError> {
    let owner = principal("sec-lead")?;
    let base_rule = VersionControlRule {
        rule_id: String::from("r-1"),
        tenant_id: tenant(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Exclusion,
        owner: owner.clone(),
        reason: String::from("hold"),
        expires_at_secs: 50_000,
    };
    let mut blank_rule = base_rule.clone();
    blank_rule.reason = String::from("   ");
    assert_eq!(
        blank_rule.validate(),
        Err(PatchError::InvalidField {
            field: "version_control_rule"
        })
    );
    let mut bad_block = base_rule.clone();
    bad_block.kind = VersionControlKind::Blocklist {
        blocked_version: String::from(" "),
    };
    assert_eq!(
        bad_block.validate(),
        Err(PatchError::InvalidField {
            field: "blocked_version"
        })
    );
    let mut bad_pin = base_rule;
    bad_pin.kind = VersionControlKind::Pin {
        pinned_version: String::new(),
    };
    assert_eq!(
        bad_pin.validate(),
        Err(PatchError::InvalidField {
            field: "pinned_version"
        })
    );

    let base_dec = DecisionNotToPatch {
        decision_id: String::from("d-1"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-1"),
        content_digest: Sha256Digest::from_bytes([0xaa; 32]),
        target_scope: String::from("group:a"),
        owner,
        justification: String::from("legacy driver"),
        compensating_controls: String::from("isolated VLAN"),
        issued_at_secs: 10_000,
        expires_at_secs: 20_000,
    };
    for mutated in [
        DecisionNotToPatch {
            decision_id: String::from(" "),
            ..base_dec.clone()
        },
        DecisionNotToPatch {
            artifact_id: String::from(" "),
            ..base_dec.clone()
        },
        DecisionNotToPatch {
            target_scope: String::from(" "),
            ..base_dec.clone()
        },
        DecisionNotToPatch {
            justification: String::from(" "),
            ..base_dec.clone()
        },
        DecisionNotToPatch {
            compensating_controls: String::from(" "),
            ..base_dec.clone()
        },
        DecisionNotToPatch {
            expires_at_secs: 10_000,
            ..base_dec.clone()
        },
    ] {
        assert!(matches!(
            verify_decision(mutated),
            Err(PatchError::InvalidDecisionNotToPatch { .. })
        ));
    }

    // Bounded TTL on DecisionNotToPatch: exact MAX_DECISION_NOT_TO_PATCH_TTL_SECS allowed, +1 rejected.
    let max_dnp_ttl = i64::try_from(MAX_DECISION_NOT_TO_PATCH_TTL_SECS).map_err(|_| {
        PatchError::InvalidField {
            field: "max_decision_not_to_patch_ttl_secs",
        }
    })?;
    let mut exact_dnp = base_dec.clone();
    exact_dnp.expires_at_secs = exact_dnp.issued_at_secs + max_dnp_ttl;
    assert!(verify_decision(exact_dnp).is_ok());

    let mut over_dnp = base_dec.clone();
    over_dnp.expires_at_secs = over_dnp.issued_at_secs + max_dnp_ttl + 1;
    assert!(matches!(
        verify_decision(over_dnp),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));

    // Custom stricter TTL via verify_with_max_ttl.
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys = signer_keys("risk-owner-ttl", 0x45);
    let t = tenant();
    let owner_id = base_dec.owner.clone();
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &owner_id,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &keys,
    }];
    let payload = encode_decision_not_to_patch_payload(&base_dec)?;
    let env = sign_envelope(SignatureDomain::PatchDecisionNotToPatch, payload, &keys)?;
    assert!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            base_dec.clone(),
            &env,
            &authorized,
            &crypto,
            10_000,
        )
        .is_ok()
    );
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            base_dec,
            &env,
            &authorized,
            &crypto,
            9_999,
        ),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    Ok(())
}

#[test]
fn anti_rollback_freshness_expiry_and_cross_schema_confusion_fail_closed() -> Result<(), PatchError>
{
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let art = sample_artifact("pkg-fresh-1", "fresh", "1.0", 1_000)?;
    let mut snap = build_snapshot(vec![art.clone()])?;
    snap.catalog_sequence = 5;
    snap.created_at_secs = 10_000;
    snap.expires_at_secs = 20_000;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;

    // Structural checks on catalog_sequence == 0 and expires_at_secs <= created_at_secs.
    let mut zero_seq = snap.clone();
    zero_seq.catalog_sequence = 0;
    assert_eq!(
        zero_seq.validate_structure(),
        Err(PatchError::InvalidField {
            field: "catalog_sequence"
        })
    );
    let mut non_pos_exp = snap.clone();
    non_pos_exp.expires_at_secs = non_pos_exp.created_at_secs;
    assert_eq!(
        non_pos_exp.validate_structure(),
        Err(PatchError::InvalidField {
            field: "expires_at_secs"
        })
    );
    let max_snap_ttl =
        i64::try_from(MAX_CATALOG_SNAPSHOT_TTL_SECS).map_err(|_| PatchError::InvalidField {
            field: "max_catalog_snapshot_ttl_secs",
        })?;
    let mut exact_ttl_snap = snap.clone();
    exact_ttl_snap.expires_at_secs = exact_ttl_snap.created_at_secs + max_snap_ttl;
    exact_ttl_snap.catalog_digest = compute_catalog_snapshot_digest(&exact_ttl_snap)?;
    assert_eq!(exact_ttl_snap.validate_structure(), Ok(()));
    let mut over_ttl_snap = snap.clone();
    over_ttl_snap.expires_at_secs = over_ttl_snap.created_at_secs + max_snap_ttl + 1;
    assert_eq!(
        over_ttl_snap.validate_structure(),
        Err(PatchError::InvalidField {
            field: "expires_at_secs"
        })
    );

    // Freshness boundaries: created_at_secs == now OK, -1 future, expires_at_secs - 1 OK, expires_at_secs expired.
    assert_eq!(snap.validate_freshness(10_000), Ok(()));
    assert_eq!(snap.validate_freshness(19_999), Ok(()));
    assert_eq!(
        snap.validate_freshness(9_999),
        Err(PatchError::CatalogSnapshotFutureTimestamp {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    assert_eq!(
        snap.validate_freshness(20_000),
        Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );

    let verified_snap = verify_snapshot(snap.clone())?;
    let mut ch = ReleaseChannel {
        channel_id: String::from("prod"),
        tenant_id: tenant(),
        pinned_snapshot_id: String::from("snap-old"),
        pinned_catalog_digest: Some(Sha256Digest::from_bytes([0xee; 32])),
        pinned_catalog_sequence: 5,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 3_600,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::new(),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut ch_map = BTreeMap::from([(String::from("prod"), ch.clone())]);
    assert_eq!(
        promote_channel_pointer(&mut ch_map, "prod", &verified_snap, 15_000, &[]),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 5,
            candidate_sequence: 5,
        })
    );
    if let Some(c) = ch_map.get_mut("prod") {
        c.pinned_catalog_sequence = 6;
    }
    assert_eq!(
        promote_channel_pointer(&mut ch_map, "prod", &verified_snap, 15_000, &[]),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 6,
            candidate_sequence: 5,
        })
    );
    if let Some(c) = ch_map.get_mut("prod") {
        c.pinned_catalog_sequence = 4;
    }
    assert_eq!(
        promote_channel_pointer(&mut ch_map, "prod", &verified_snap, 9_999, &[]),
        Err(PatchError::CatalogSnapshotFutureTimestamp {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    assert_eq!(
        promote_channel_pointer(&mut ch_map, "prod", &verified_snap, 20_000, &[]),
        Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    promote_channel_pointer(&mut ch_map, "prod", &verified_snap, 15_000, &[])?;
    assert_eq!(ch_map["prod"].pinned_catalog_sequence, 5);
    ch = ch_map["prod"].clone();

    // Eligibility rejects mismatched pinned_catalog_sequence, future, and expired snapshots.
    let ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let mut stale_seq_ch = ch;
    stale_seq_ch.pinned_catalog_sequence = 4;
    let stale_seq_map = BTreeMap::from([(String::from("prod"), stale_seq_ch)]);
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_snap,
            &stale_seq_map,
            "prod",
            &ep,
            "pkg-fresh-1",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 15_000,
            },
        ),
        Err(PatchError::SnapshotSequenceNotPinnedToChannel {
            snapshot_sequence: 5,
            pinned_sequence: 4,
        })
    );
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_snap,
            &ch_map,
            "prod",
            &ep,
            "pkg-fresh-1",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 9_999,
            },
        ),
        Err(PatchError::CatalogSnapshotFutureTimestamp {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_snap,
            &ch_map,
            "prod",
            &ep,
            "pkg-fresh-1",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: 20_000,
            },
        ),
        Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );

    // Offline bundle rollback, mismatched sequence, over-extended expiry, and expired bundle.
    let bundle_signer = principal("airgap-bundler")?;
    let bundle_keys = signer_keys("bundler", 0x61);
    let catalog_keys = signer_keys("catalog", 0x11);
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &catalog_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            "prod",
            &snap.snapshot_id,
            snap.catalog_sequence,
            18_000,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: 18_000,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env.clone(),
        snapshot_envelope: snap_env.clone(),
        snapshot: snap.clone(),
    };
    let t = tenant();
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_catalog = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &catalog_keys,
    }];
    let mut import_ch = ReleaseChannel::new("prod", tenant(), 3_600)?;
    import_ch.pinned_catalog_sequence = 5;
    import_ch.pinned_catalog_digest = Some(Sha256Digest::from_bytes([0xee; 32]));
    let mut import_map = BTreeMap::from([(String::from("prod"), import_ch)]);

    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 15_000,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 5,
            candidate_sequence: 5,
        })
    );
    if let Some(c) = import_map.get_mut("prod") {
        c.pinned_catalog_sequence = 0;
        c.pinned_catalog_digest = None;
    }
    let mut wrong_bundle_seq = bundle.clone();
    wrong_bundle_seq.catalog_sequence = 4;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            wrong_bundle_seq.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 15_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    wrong_bundle_seq.bundle_envelope = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            "prod",
            &snap.snapshot_id,
            4,
            18_000,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            wrong_bundle_seq,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 15_000,
                waivers: &[],
            },
        ),
        Err(PatchError::OfflineBundleSequenceMismatch {
            bundle_sequence: 4,
            snapshot_sequence: 5,
        })
    );
    let mut over_exp_bundle = bundle.clone();
    over_exp_bundle.expires_at_secs = snap.expires_at_secs + 1;
    // Un-resigned expiry mutation fails outer signature verification before field bounds checks.
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            over_exp_bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 15_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    // Re-signed bundle with expiry exceeding snapshot expiry is rejected after signature verification.
    over_exp_bundle.bundle_envelope = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            &over_exp_bundle.target_channel_id,
            &over_exp_bundle.snapshot.snapshot_id,
            over_exp_bundle.catalog_sequence,
            over_exp_bundle.expires_at_secs,
            &over_exp_bundle.declared_catalog_digest,
            &over_exp_bundle.bundle_signer_id,
        )?,
        &bundle_keys,
    )?;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            over_exp_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 15_000,
                waivers: &[],
            },
        ),
        Err(PatchError::InvalidField {
            field: "expires_at_secs"
        })
    );
    let mut pre_created_bundle = bundle.clone();
    pre_created_bundle.expires_at_secs = snap.created_at_secs;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            pre_created_bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 9_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    pre_created_bundle.bundle_envelope = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            &pre_created_bundle.target_channel_id,
            &pre_created_bundle.snapshot.snapshot_id,
            pre_created_bundle.catalog_sequence,
            pre_created_bundle.expires_at_secs,
            &pre_created_bundle.declared_catalog_digest,
            &pre_created_bundle.bundle_signer_id,
        )?,
        &bundle_keys,
    )?;
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            pre_created_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 9_000,
                waivers: &[],
            },
        ),
        Err(PatchError::InvalidField {
            field: "expires_at_secs"
        })
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 18_000,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogSnapshotExpired {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 9_999,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogSnapshotFutureTimestamp {
            snapshot_id: snap.snapshot_id.clone(),
        })
    );
    if let Some(c) = import_map.get_mut("prod") {
        c.pinned_catalog_sequence = 4;
        c.pinned_catalog_digest = Some(Sha256Digest::from_bytes([0xee; 32]));
    }
    assert!(
        import_offline_catalog_bundle(
            &tenant(),
            &import_map,
            "prod",
            bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_catalog,
                crypto: &crypto,
                now_secs: 17_999,
                waivers: &[],
            },
        )
        .is_ok()
    );

    // Cross-schema signature confusion inside ContentManifest fails closed.
    let shared_keys = signer_keys("shared-manifest", 0x77);
    let shared_signer = snap.signer_id.clone();
    let shared_auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &shared_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &shared_keys,
    }];
    let bundle_signed_by_catalog = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &tenant(),
            "prod",
            &snap.snapshot_id,
            snap.catalog_sequence,
            snap.expires_at_secs,
            &snap.catalog_digest,
            &shared_signer,
        )?,
        &shared_keys,
    )?;
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            snap.clone(),
            &bundle_signed_by_catalog,
            &shared_auth,
            &crypto,
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    assert_eq!(
        VerifiedCatalogSnapshot::verify(snap, &bundle_env, &shared_auth, &crypto),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    let _ = snap_env;

    // Cross-schema signature confusion inside TenantAuthorization fails closed.
    let dual_owner = principal("dual-auth")?;
    let dual_keys = signer_keys("dual-auth", 0x78);
    let dual_auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &dual_owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &dual_keys,
    }];
    let waiver_for_cross = EmergencyAgeWaiver {
        tenant_id: tenant(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-2026-12-01"),
        catalog_digest: Sha256Digest::from_bytes([0x11; 32]),
        artifact_id: String::from("pkg-fresh-1"),
        content_digest: art.content_digest,
        approver_a: dual_owner.clone(),
        approver_b: principal("second-approver")?,
        justification: String::from("cross-schema check"),
        issued_at_secs: 10_000,
        expires_at_secs: 12_000,
    };
    let waiver_env = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        encode_emergency_waiver_payload(&waiver_for_cross)?,
        &dual_keys,
    )?;
    let dnp = DecisionNotToPatch {
        decision_id: String::from("dnp-cross"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-fresh-1"),
        content_digest: art.content_digest,
        target_scope: String::from("site:a"),
        owner: dual_owner.clone(),
        justification: String::from("cross-schema check"),
        compensating_controls: String::from("waf"),
        issued_at_secs: 10_000,
        expires_at_secs: 12_000,
    };
    assert_eq!(
        VerifiedDecisionNotToPatch::verify(dnp, &waiver_env, &dual_auth, &crypto),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    Ok(())
}

#[test]
fn dependency_limits_memoization_and_unrelated_root_waiver_behave_deterministically()
-> Result<(), PatchError> {
    // Fan-out exact boundary: MAX_ARTIFACT_DEPENDENCIES allowed, +1 rejected.
    let mut root_exact_fanout = sample_artifact("root-fanout", "root", "1.0", 1_000)?;
    let mut arts_exact = Vec::new();
    for idx in 0..MAX_ARTIFACT_DEPENDENCIES {
        let dep_id = format!("dep-{idx:02}");
        root_exact_fanout.dependencies.push(dep_id.clone());
        arts_exact.push(sample_artifact(&dep_id, &dep_id, "1.0", 1_000)?);
    }
    arts_exact.push(root_exact_fanout);
    let snap_exact_fanout = build_snapshot(arts_exact)?;
    assert_eq!(snap_exact_fanout.validate_structure(), Ok(()));

    let mut root_over_fanout = sample_artifact("root-fanout", "root", "1.0", 1_000)?;
    for idx in 0..=MAX_ARTIFACT_DEPENDENCIES {
        root_over_fanout.dependencies.push(format!("dep-{idx:02}"));
    }
    let snap_over_fanout = build_snapshot(vec![root_over_fanout])?;
    assert!(matches!(
        snap_over_fanout.validate_structure(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    // Depth exact boundary: MAX_DEPENDENCY_DEPTH edges (33 nodes) allowed, 33 edges rejected
    // on both uncached traversal (a00 -> ... -> a33) and cached traversal (z-root -> a01).
    let build_chain = |edges: usize, prefix_first: &str| -> Result<CatalogSnapshot, PatchError> {
        let mut list = Vec::new();
        for i in 0..=edges {
            let id = if i == 0 {
                String::from(prefix_first)
            } else {
                format!("node-{i:02}")
            };
            let mut a = sample_artifact(&id, &id, "1.0", 1_000)?;
            if i < edges {
                a.dependencies.push(format!("node-{:02}", i + 1));
            }
            list.push(a);
        }
        build_snapshot(list)
    };
    assert_eq!(
        build_chain(MAX_DEPENDENCY_DEPTH, "a-root")?.validate_structure(),
        Ok(())
    );
    assert_eq!(
        build_chain(MAX_DEPENDENCY_DEPTH, "z-root")?.validate_structure(),
        Ok(())
    );
    assert!(matches!(
        build_chain(MAX_DEPENDENCY_DEPTH + 1, "a-root")?.validate_structure(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));
    assert!(matches!(
        build_chain(MAX_DEPENDENCY_DEPTH + 1, "z-root")?.validate_structure(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    // Direct unit tests on iterative Tarjan SCC validate_dependency_depth (diamond DAG, dense
    // K_20 cycle completing in linear time, and supersedes/artifact/edge bounds).
    let mut diamond_map = BTreeMap::new();
    for level in 0..10usize {
        for branch in ['a', 'b'] {
            let id = format!("d{level:02}-{branch}");
            let mut entry = sample_artifact(&id, &id, "1.0", 1_000)?;
            if level + 1 < 10 {
                entry.dependencies.push(format!("d{:02}-a", level + 1));
                entry.dependencies.push(format!("d{:02}-b", level + 1));
            }
            diamond_map.insert(id, entry);
        }
    }
    assert_eq!(validate_dependency_depth(&diamond_map), Ok(()));

    // Dense K_20 complete directed cycle graph completes linearly without exponential blowup.
    let mut k20_map = BTreeMap::new();
    for i in 0..20usize {
        let id = format!("k-{i:02}");
        let mut entry = sample_artifact(&id, &id, "1.0", 1_000)?;
        for j in 0..20usize {
            if i != j {
                entry.dependencies.push(format!("k-{j:02}"));
            }
        }
        k20_map.insert(id, entry);
    }
    assert_eq!(validate_dependency_depth(&k20_map), Ok(()));

    // Supersedes limit enforced.
    let mut over_sup = sample_artifact("over-sup", "over", "1.0", 1_000)?;
    for idx in 0..=MAX_ARTIFACT_SUPERSEDES {
        over_sup.supersedes.push(format!("old-{idx:02}"));
    }
    let snap_over_sup = build_snapshot(vec![over_sup])?;
    assert!(matches!(
        snap_over_sup.validate_structure(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    // Signature verification runs BEFORE digest computation and dependency-graph traversal
    // on untrusted snapshots.
    let mut over_depth_snap = build_chain(MAX_DEPENDENCY_DEPTH + 1, "sig-first")?;
    over_depth_snap.catalog_digest = Sha256Digest::from_bytes([0xff; 32]);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let t = tenant();
    let keys = signer_keys("catalog", 0x11);
    let bad_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        b"wrong-subject".to_vec(),
        &keys,
    )?;
    assert_eq!(
        VerifiedCatalogSnapshot::verify(
            over_depth_snap,
            &bad_env,
            &[AuthorizedSigner {
                tenant_id: &t,
                principal_id: &principal("catalog-signer")?,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &keys,
            }],
            &crypto,
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );

    // Cycles bounded by MAX_DEPENDENCY_DEPTH (<= 32 nodes) are permitted in structural
    // validation so eligibility reports BlockedByDependencyCycle; oversized cycles (> 32
    // nodes, e.g., 33-node and 128-node cycles) fail closed at validate_dependency_depth.
    let build_cycle_map = |n: usize| -> Result<BTreeMap<String, ArtifactEntry>, PatchError> {
        let mut m = BTreeMap::new();
        for i in 0..n {
            let id = format!("ring-{i:04}");
            let mut e = sample_artifact(&id, &id, "1.0", 1_000)?;
            e.dependencies.push(format!("ring-{:04}", (i + 1) % n));
            m.insert(id, e);
        }
        Ok(m)
    };
    assert_eq!(
        validate_dependency_depth(&build_cycle_map(MAX_DEPENDENCY_DEPTH)?),
        Ok(())
    );
    assert!(matches!(
        validate_dependency_depth(&build_cycle_map(MAX_DEPENDENCY_DEPTH + 1)?),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));
    assert!(matches!(
        validate_dependency_depth(&build_cycle_map(128)?),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    let mut cyc_map = BTreeMap::new();
    let mut ca = sample_artifact("cyc-a", "ca", "1.0", 1_000)?;
    ca.dependencies.push(String::from("cyc-b"));
    let mut cb = sample_artifact("cyc-b", "cb", "1.0", 1_000)?;
    cb.dependencies.push(String::from("cyc-a"));
    cyc_map.insert(ca.artifact_id.clone(), ca);
    cyc_map.insert(cb.artifact_id.clone(), cb);
    assert_eq!(validate_dependency_depth(&cyc_map), Ok(()));

    // Direct unit test on iterative evaluate_installability_iterative (diamond DAG, cycle,
    // dense K_20 cycle, and non-recursive collapse_dependency_failure).
    let diamond_snap = build_snapshot(diamond_map.into_values().collect())?;
    let mut ch = ReleaseChannel::new("prod", tenant(), 3_600)?;
    ch.pinned_snapshot_id = diamond_snap.snapshot_id.clone();
    ch.pinned_catalog_digest = Some(diamond_snap.catalog_digest);
    ch.pinned_catalog_sequence = diamond_snap.catalog_sequence;
    let ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let d00_art = diamond_snap
        .artifacts
        .get("d00-a")
        .ok_or(PatchError::EmptyCatalogSnapshot)?;
    let empty_waivers = BTreeMap::new();
    let empty_revoked = BTreeSet::new();
    let empty_revoked_digests = BTreeSet::new();
    let empty_ctx = PatchEligibilityContext {
        rules: &[],
        waivers: &[],
        decisions: &[],
        now_secs: 20_000,
    };
    let status = evaluate_installability_iterative(
        &InstallabilityEval {
            snap: &diamond_snap,
            channel: &ch,
            effective_revoked: &empty_revoked,
            effective_revoked_digests: &empty_revoked_digests,
            endpoint: &ep,
            context: &empty_ctx,
            waiver_index: &empty_waivers,
        },
        d00_art,
    )?;
    assert_eq!(status, InstallabilityStatus::Installable);

    let cyc_snap = build_snapshot(cyc_map.into_values().collect())?;
    let cyc_art = cyc_snap
        .artifacts
        .get("cyc-a")
        .ok_or(PatchError::EmptyCatalogSnapshot)?;
    let cyc_status = evaluate_installability_iterative(
        &InstallabilityEval {
            snap: &cyc_snap,
            channel: &ch,
            effective_revoked: &empty_revoked,
            effective_revoked_digests: &empty_revoked_digests,
            endpoint: &ep,
            context: &empty_ctx,
            waiver_index: &empty_waivers,
        },
        cyc_art,
    )?;
    assert_eq!(
        cyc_status,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("cyc-b"),
            root_cause_artifact_id: String::from("cyc-b"),
            root_cause_kind: DependencyBlockKind::BlockedByDependencyCycle {
                cycle_artifact_id: String::from("cyc-a"),
            },
        }
    );

    // Dense K_20 evaluation terminates linearly thanks to iterative DFS memoization.
    let k20_snap = build_snapshot(k20_map.into_values().collect())?;
    let k20_art = k20_snap
        .artifacts
        .get("k-00")
        .ok_or(PatchError::EmptyCatalogSnapshot)?;
    let k20_status = evaluate_installability_iterative(
        &InstallabilityEval {
            snap: &k20_snap,
            channel: &ch,
            effective_revoked: &empty_revoked,
            effective_revoked_digests: &empty_revoked_digests,
            endpoint: &ep,
            context: &empty_ctx,
            waiver_index: &empty_waivers,
        },
        k20_art,
    )?;
    assert!(matches!(
        k20_status,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            root_cause_kind: DependencyBlockKind::BlockedByDependencyCycle { .. },
            ..
        }
    ));

    // Unrelated emergency waiver passed at root is ignored for another artifact and yields
    // BlockedByReleaseAge rather than InvalidEmergencyWaiver.
    let immature_root = sample_artifact("pkg-immature", "immature", "1.0", 19_000)?;
    let other_target = sample_artifact("pkg-other", "other", "1.0", 19_000)?;
    let imm_snap = build_snapshot(vec![immature_root, other_target.clone()])?;
    let verified_imm = verify_snapshot(imm_snap.clone())?;
    let mut imm_ch = ReleaseChannel::new("prod", tenant(), 3_600)?;
    imm_ch.pinned_snapshot_id = imm_snap.snapshot_id.clone();
    imm_ch.pinned_catalog_digest = Some(imm_snap.catalog_digest);
    imm_ch.pinned_catalog_sequence = imm_snap.catalog_sequence;
    let imm_map = BTreeMap::from([(String::from("prod"), imm_ch)]);
    let unrelated_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: tenant(),
        channel_id: String::from("prod"),
        snapshot_id: imm_snap.snapshot_id.clone(),
        catalog_digest: imm_snap.catalog_digest,
        artifact_id: String::from("pkg-other"),
        content_digest: other_target.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("scoped strictly to pkg-other"),
        issued_at_secs: 19_000,
        expires_at_secs: 25_000,
    })?;
    let report = evaluate_patch_eligibility(
        &verified_imm,
        &imm_map,
        "prod",
        &ep,
        "pkg-immature",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&unrelated_waiver),
            now_secs: 20_000,
        },
    )?;
    assert_eq!(report.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        report.installability,
        InstallabilityStatus::BlockedByReleaseAge {
            observed_age_secs: 1_000,
            required_age_secs: 3_600,
        }
    );
    Ok(())
}

#[test]
fn catalog_boundary_validation_version_rule_guards_and_sla_publication_edge()
-> Result<(), PatchError> {
    // Emergency waiver TTL ceiling is exactly 7 days (604_800 seconds).
    assert_eq!(MAX_EMERGENCY_WAIVER_TTL_SECS, 604_800);

    // CatalogSnapshot::validate_structure rejects blank artifact name and blank version independently.
    let art = sample_artifact("pkg-boundary", "openssl", "3.2.1", 10_000)?;
    let snap = build_snapshot(vec![art.clone()])?;
    let mut blank_name = snap.clone();
    if let Some(entry) = blank_name.artifacts.get_mut("pkg-boundary") {
        entry.name = String::from("  ");
    }
    assert_eq!(
        blank_name.validate_structure(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );
    let mut blank_version = snap.clone();
    if let Some(entry) = blank_version.artifacts.get_mut("pkg-boundary") {
        entry.version = String::from("  ");
    }
    assert_eq!(
        blank_version.validate_structure(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    // VersionControlRule::validate rejects blank artifact_name and blank reason independently.
    let base_rule = VersionControlRule {
        rule_id: String::from("rule-1"),
        tenant_id: tenant(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Exclusion,
        owner: principal("sec-lead")?,
        reason: String::from("change freeze"),
        expires_at_secs: 50_000,
    };
    let mut blank_rule_artifact = base_rule.clone();
    blank_rule_artifact.artifact_name = String::from(" ");
    assert_eq!(
        blank_rule_artifact.validate(),
        Err(PatchError::InvalidField {
            field: "version_control_rule",
        })
    );
    let mut blank_rule_reason = base_rule;
    blank_rule_reason.reason = String::from(" ");
    assert_eq!(
        blank_rule_reason.validate(),
        Err(PatchError::InvalidField {
            field: "version_control_rule",
        })
    );

    // Non-matching Blocklist version and matching Pin version both allow Installable.
    let verified_snap = verify_snapshot(snap.clone())?;
    let ch = ReleaseChannel {
        channel_id: String::from("prod"),
        tenant_id: tenant(),
        pinned_snapshot_id: snap.snapshot_id.clone(),
        pinned_catalog_digest: Some(snap.catalog_digest),
        pinned_catalog_sequence: snap.catalog_sequence,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::new(),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let ch_map = BTreeMap::from([(String::from("prod"), ch.clone())]);
    let ep = EndpointPatchProfile {
        tenant_id: tenant(),
        target_scope: String::from("prod-eu"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let rules = vec![
        VersionControlRule {
            rule_id: String::from("blk-other"),
            tenant_id: tenant(),
            artifact_name: String::from("openssl"),
            kind: VersionControlKind::Blocklist {
                blocked_version: String::from("3.2.9"),
            },
            owner: principal("sec-lead")?,
            reason: String::from("block unrelated regression version"),
            expires_at_secs: 50_000,
        },
        VersionControlRule {
            rule_id: String::from("pin-exact"),
            tenant_id: tenant(),
            artifact_name: String::from("openssl"),
            kind: VersionControlKind::Pin {
                pinned_version: String::from("3.2.1"),
            },
            owner: principal("sec-lead")?,
            reason: String::from("pin validated release"),
            expires_at_secs: 50_000,
        },
    ];
    let eligibility = evaluate_patch_eligibility(
        &verified_snap,
        &ch_map,
        "prod",
        &ep,
        "pkg-boundary",
        &PatchEligibilityContext {
            rules: &rules,
            decisions: &[],
            waivers: &[],
            now_secs: 20_000,
        },
    )?;
    assert_eq!(eligibility.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        eligibility.installability,
        InstallabilityStatus::Installable
    );

    // SLA evaluation allows published_at_secs == now_secs (zero elapsed age, not future).
    let sla_policy = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 86_400,
    };
    let sla_status =
        evaluate_sla_status(&ep, &art, false, &sla_policy, None, art.published_at_secs)?;
    assert_eq!(
        sla_status,
        PatchSlaStatus::WithinSla {
            remaining_secs: sla_policy.max_secs_for(art.severity),
        }
    );

    // Exact boundary checks for MAX_CATALOG_ARTIFACTS, MAX_ARTIFACT_SUPERSEDES, and
    // MAX_CATALOG_DEPENDENCY_EDGES (at-limit succeeds, limit + 1 fails closed).
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let snap_signer = principal("svc:catalog-signer")?;
    let snap_keys = signer_keys("catalog-signer", 0x50);
    let owner_t = tenant();
    let snap_auth = [AuthorizedSigner {
        tenant_id: &owner_t,
        principal_id: &snap_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &snap_keys,
    }];

    let mut exact_artifacts = BTreeMap::new();
    for idx in 0..MAX_CATALOG_ARTIFACTS {
        let id = format!("a-{idx:04}");
        exact_artifacts.insert(id.clone(), sample_artifact(&id, "pkg", "1.0", 1_000)?);
    }
    let mut exact_art_snap = CatalogSnapshot {
        snapshot_id: String::from("snap-exact-arts"),
        tenant_id: tenant(),
        catalog_sequence: 1,
        created_at_secs: 1_000,
        expires_at_secs: 20_000,
        metadata_source: String::from("vendor-feed"),
        signer_id: snap_signer.clone(),
        artifacts: exact_artifacts,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    exact_art_snap.catalog_digest = compute_catalog_snapshot_digest(&exact_art_snap)?;
    assert_eq!(exact_art_snap.validate_basic_bounds(), Ok(()));
    assert_eq!(exact_art_snap.verify_content_digest(), Ok(()));

    exact_art_snap.artifacts.insert(
        String::from("a-overflow"),
        sample_artifact("a-overflow", "pkg", "1.0", 1_000)?,
    );
    assert!(matches!(
        exact_art_snap.validate_basic_bounds(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    let mut exact_sup_art = sample_artifact("sup-max", "pkg", "1.0", 1_000)?;
    exact_sup_art.supersedes = (0..MAX_ARTIFACT_SUPERSEDES)
        .map(|i| format!("old-{i:03}"))
        .collect();
    let mut exact_sup_snap = CatalogSnapshot {
        snapshot_id: String::from("snap-exact-sup"),
        tenant_id: tenant(),
        catalog_sequence: 1,
        created_at_secs: 1_000,
        expires_at_secs: 20_000,
        metadata_source: String::from("vendor-feed"),
        signer_id: snap_signer.clone(),
        artifacts: BTreeMap::from([(String::from("sup-max"), exact_sup_art)]),
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    exact_sup_snap.catalog_digest = compute_catalog_snapshot_digest(&exact_sup_snap)?;
    assert_eq!(exact_sup_snap.validate_basic_bounds(), Ok(()));
    assert_eq!(exact_sup_snap.verify_content_digest(), Ok(()));

    // Exact MAX_CATALOG_DEPENDENCY_EDGES (256 artifacts x 64 deps = 16_384) succeeds;
    // 16_385 edges fails closed.
    let mut exact_edges_map = BTreeMap::new();
    let shared_deps: Vec<String> = (0..MAX_ARTIFACT_DEPENDENCIES)
        .map(|i| format!("dep-{i:03}"))
        .collect();
    let full_nodes = MAX_CATALOG_DEPENDENCY_EDGES / MAX_ARTIFACT_DEPENDENCIES;
    for idx in 0..full_nodes {
        let id = format!("edge-{idx:04}");
        let mut e = sample_artifact(&id, "pkg", "1.0", 1_000)?;
        e.dependencies = shared_deps.clone();
        exact_edges_map.insert(id, e);
    }
    let mut exact_edges_snap = CatalogSnapshot {
        snapshot_id: String::from("snap-exact-edges"),
        tenant_id: tenant(),
        catalog_sequence: 1,
        created_at_secs: 1_000,
        expires_at_secs: 20_000,
        metadata_source: String::from("vendor-feed"),
        signer_id: snap_signer.clone(),
        artifacts: exact_edges_map,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    exact_edges_snap.catalog_digest = compute_catalog_snapshot_digest(&exact_edges_snap)?;
    assert_eq!(exact_edges_snap.validate_basic_bounds(), Ok(()));
    assert_eq!(exact_edges_snap.verify_content_digest(), Ok(()));

    let mut extra_edge_art = sample_artifact("edge-overflow", "pkg", "1.0", 1_000)?;
    extra_edge_art.dependencies = vec![String::from("dep-000")];
    exact_edges_snap
        .artifacts
        .insert(String::from("edge-overflow"), extra_edge_art);
    assert!(matches!(
        exact_edges_snap.validate_basic_bounds(),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    // VerifiedDecisionNotToPatch::verify_with_max_ttl rejects max_ttl_secs == 0 and
    // max_ttl_secs > MAX_DECISION_NOT_TO_PATCH_TTL_SECS independently.
    let owner = principal("sec-owner")?;
    let owner_keys = signer_keys("sec-owner", 0x51);
    let owner_auth = [AuthorizedSigner {
        tenant_id: &owner_t,
        principal_id: &owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &owner_keys,
    }];
    let dec = DecisionNotToPatch {
        decision_id: String::from("dec-ttl-bound"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-boundary"),
        content_digest: art.content_digest,
        target_scope: String::from("site:a"),
        owner: owner.clone(),
        justification: String::from("compensating firewall"),
        compensating_controls: String::from("isolated vlan"),
        issued_at_secs: 1_000,
        expires_at_secs: 2_000,
    };
    let dec_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        encode_decision_not_to_patch_payload(&dec)?,
        &owner_keys,
    )?;
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            dec.clone(),
            &dec_env,
            &owner_auth,
            &crypto,
            0,
        ),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            dec.clone(),
            &dec_env,
            &owner_auth,
            &crypto,
            MAX_DECISION_NOT_TO_PATCH_TTL_SECS + 1,
        ),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    assert!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            dec,
            &dec_env,
            &owner_auth,
            &crypto,
            MAX_DECISION_NOT_TO_PATCH_TTL_SECS,
        )
        .is_ok()
    );

    // import_offline_catalog_bundle rejects channel tenant mismatch and snapshot tenant
    // mismatch independently.
    let foreign_tenant = TenantId::from_bytes([0xee; 16]);
    let bundle_signer = principal("svc:airgap-bundle")?;
    let bundle_keys = signer_keys("airgap-bundle", 0x52);
    let bundle_auth = [AuthorizedSigner {
        tenant_id: &owner_t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let mut import_snap = CatalogSnapshot {
        snapshot_id: String::from("snap-import-t"),
        tenant_id: tenant(),
        catalog_sequence: 2,
        created_at_secs: 1_000,
        expires_at_secs: 50_000,
        metadata_source: String::from("vendor-feed"),
        signer_id: snap_signer.clone(),
        artifacts: BTreeMap::from([(
            String::from("pkg-1"),
            sample_artifact("pkg-1", "pkg", "1.0", 1_000)?,
        )]),
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    import_snap.catalog_digest = compute_catalog_snapshot_digest(&import_snap)?;
    let import_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&import_snap)?,
        &snap_keys,
    )?;
    let import_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &owner_t,
            "prod",
            &import_snap.snapshot_id,
            2,
            40_000,
            &import_snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let import_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: 2,
        expires_at_secs: 40_000,
        declared_catalog_digest: import_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: import_bundle_env,
        snapshot_envelope: import_snap_env,
        snapshot: import_snap,
    };
    let mut wrong_ch = ch;
    wrong_ch.tenant_id = foreign_tenant.clone();
    let wrong_ch_map = BTreeMap::from([(String::from("prod"), wrong_ch)]);
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &wrong_ch_map,
            "prod",
            import_bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &bundle_auth,
                authorized_catalog_signers: &snap_auth,
                crypto: &crypto,
                now_secs: 2_000,
                waivers: &[],
            },
        ),
        Err(PatchError::TenantMismatch)
    );
    // Tampering snapshot.tenant_id without a valid foreign-tenant signature fails at
    // snapshot signature verification before channel/tenant state checks.
    let mut tampered_snap_bundle = import_bundle.clone();
    tampered_snap_bundle.snapshot.tenant_id = foreign_tenant.clone();
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &ch_map,
            "prod",
            tampered_snap_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &bundle_auth,
                authorized_catalog_signers: &snap_auth,
                crypto: &crypto,
                now_secs: 2_000,
                waivers: &[],
            },
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    // When both outer bundle (tenant()) and inner snapshot (foreign_tenant) carry valid
    // signatures, cross-tenant snapshot mismatch is rejected after verification.
    let mut foreign_snap = import_bundle.snapshot.clone();
    foreign_snap.tenant_id = foreign_tenant.clone();
    foreign_snap.catalog_digest = compute_catalog_snapshot_digest(&foreign_snap)?;
    let foreign_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&foreign_snap)?,
        &snap_keys,
    )?;
    let foreign_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &owner_t,
            "prod",
            &foreign_snap.snapshot_id,
            2,
            40_000,
            &foreign_snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let cross_tenant_signed_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: 2,
        expires_at_secs: 40_000,
        declared_catalog_digest: foreign_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: foreign_bundle_env,
        snapshot_envelope: foreign_snap_env,
        snapshot: foreign_snap,
    };
    let foreign_snap_auth = [AuthorizedSigner {
        tenant_id: &foreign_tenant,
        principal_id: &snap_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &snap_keys,
    }];
    assert_eq!(
        import_offline_catalog_bundle(
            &tenant(),
            &ch_map,
            "prod",
            cross_tenant_signed_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &bundle_auth,
                authorized_catalog_signers: &foreign_snap_auth,
                crypto: &crypto,
                now_secs: 2_000,
                waivers: &[],
            },
        ),
        Err(PatchError::TenantMismatch)
    );
    Ok(())
}

#[test]
fn catalog_basic_bounds_enforce_string_lengths_and_os_family_cardinality() -> Result<(), PatchError>
{
    let base_art = sample_artifact("pkg-1", "pkg", "1.0.0", 1_000)?;
    let base_snap = CatalogSnapshot {
        snapshot_id: "s".repeat(MAX_CATALOG_ID_BYTES),
        tenant_id: tenant(),
        catalog_sequence: 1,
        created_at_secs: 1_000,
        expires_at_secs: 50_000,
        metadata_source: "m".repeat(MAX_METADATA_SOURCE_BYTES),
        signer_id: principal("svc:catalog-signer")?,
        artifacts: BTreeMap::from([(
            "a".repeat(MAX_CATALOG_ID_BYTES),
            ArtifactEntry {
                artifact_id: "a".repeat(MAX_CATALOG_ID_BYTES),
                name: "n".repeat(MAX_ARTIFACT_NAME_BYTES),
                version: "v".repeat(MAX_ARTIFACT_VERSION_BYTES),
                applicable_os_families: (0..MAX_APPLICABLE_OS_FAMILIES)
                    .map(|i| format!("{:0width$}", i, width = MAX_OS_FAMILY_BYTES))
                    .collect(),
                dependencies: vec!["d".repeat(MAX_CATALOG_ID_BYTES)],
                supersedes: vec!["u".repeat(MAX_CATALOG_ID_BYTES)],
                ..base_art
            },
        )]),
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    // Exact at-limit values pass basic structural validation.
    assert_eq!(base_snap.validate_basic_bounds(), Ok(()));

    let mut over_snap_id = base_snap.clone();
    over_snap_id.snapshot_id = "s".repeat(MAX_CATALOG_ID_BYTES + 1);
    assert_eq!(
        over_snap_id.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "snapshot_id",
        })
    );

    let mut over_meta = base_snap.clone();
    over_meta.metadata_source = "m".repeat(MAX_METADATA_SOURCE_BYTES + 1);
    assert_eq!(
        over_meta.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "metadata_source",
        })
    );

    let mut over_art_id = base_snap.clone();
    let long_id = "a".repeat(MAX_CATALOG_ID_BYTES + 1);
    let mut art_copy = sample_artifact(&long_id, "pkg", "1.0.0", 1_000)?;
    art_copy.artifact_id = long_id.clone();
    over_art_id.artifacts = BTreeMap::from([(long_id, art_copy)]);
    assert_eq!(
        over_art_id.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_name = base_snap.clone();
    if let Some(entry) = over_name.artifacts.values_mut().next() {
        entry.name = "n".repeat(MAX_ARTIFACT_NAME_BYTES + 1);
    }
    assert_eq!(
        over_name.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_version = base_snap.clone();
    if let Some(entry) = over_version.artifacts.values_mut().next() {
        entry.version = "v".repeat(MAX_ARTIFACT_VERSION_BYTES + 1);
    }
    assert_eq!(
        over_version.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_os_count = base_snap.clone();
    if let Some(entry) = over_os_count.artifacts.values_mut().next() {
        entry
            .applicable_os_families
            .insert(String::from("extra-os"));
    }
    assert_eq!(
        over_os_count.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut blank_os = base_snap.clone();
    if let Some(entry) = blank_os.artifacts.values_mut().next() {
        entry.applicable_os_families = BTreeSet::from([String::from("   ")]);
    }
    assert_eq!(
        blank_os.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_os_len = base_snap.clone();
    if let Some(entry) = over_os_len.artifacts.values_mut().next() {
        entry.applicable_os_families = BTreeSet::from(["o".repeat(MAX_OS_FAMILY_BYTES + 1)]);
    }
    assert_eq!(
        over_os_len.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_dep = base_snap.clone();
    if let Some(entry) = over_dep.artifacts.values_mut().next() {
        entry.dependencies = vec!["d".repeat(MAX_CATALOG_ID_BYTES + 1)];
    }
    assert_eq!(
        over_dep.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut over_sup = base_snap;
    if let Some(entry) = over_sup.artifacts.values_mut().next() {
        entry.supersedes = vec!["u".repeat(MAX_CATALOG_ID_BYTES + 1)];
    }
    assert_eq!(
        over_sup.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );
    Ok(())
}

#[test]
fn release_channel_restore_preserves_rollback_and_revocation_across_restarts()
-> Result<(), PatchError> {
    let t = tenant();
    let foreign_t = TenantId::from_bytes([0xee; 16]);
    let keys = signer_keys("catalog-restore", 0x41);
    let bundle_keys = signer_keys("bundle-restore", 0x42);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("bundle-signer")?;
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mk_verified = |seq: u64,
                       art_id: &str|
     -> Result<
        (
            CatalogSnapshot,
            CoSignatureEnvelope,
            VerifiedCatalogSnapshot,
        ),
        PatchError,
    > {
        let mut art = sample_artifact(art_id, "pkg", "1.0.0", 1_000)?;
        art.content_digest = Sha256Digest::from_bytes([u8::try_from(seq).unwrap_or(0); 32]);
        let mut snap = build_snapshot(vec![art])?;
        snap.snapshot_id = format!("snap-seq-{seq}");
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 100_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &keys,
        )?;
        let verified = VerifiedCatalogSnapshot::verify(snap.clone(), &env, &auth_cat, &crypto)?;
        Ok((snap, env, verified))
    };

    let (snap1, env1, verified1) = mk_verified(1, "pkg-v1")?;
    let (_snap2, _env2, verified2) = mk_verified(2, "pkg-v2")?;
    let (_snap3_rev, _env3_rev, verified3_rev) = mk_verified(3, "pkg-v2")?;
    let (_snap3_clean, _env3_clean, verified3_clean) = mk_verified(3, "pkg-v3")?;

    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 3_600)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary.clone()),
        (String::from("prod"), prod),
    ]);
    promote_channel_pointer(&mut channels, "prod", &verified1, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &verified2, 10_000, &[])?;
    let _ = cascade_revocation(&mut channels, "prod", "pkg-v2")?;
    let saved = channels
        .get("prod")
        .ok_or(PatchError::ChannelNotFound {
            channel_id: String::from("prod"),
        })?
        .snapshot_state();

    // Simulate restart: restore from persisted snapshot and verify anti-rollback & revocation.
    let restored = ReleaseChannel::restore(saved.clone(), &t)?;
    assert_eq!(restored.channel_id(), "prod");
    assert_eq!(restored.tenant_id(), &t);
    assert_eq!(restored.pinned_snapshot_id(), "snap-seq-2");
    assert_eq!(
        restored.pinned_catalog_digest(),
        Some(verified2.snapshot().catalog_digest)
    );
    assert_eq!(restored.pinned_catalog_sequence(), 2);
    assert_eq!(restored.min_release_age_secs(), 3_600);
    assert_eq!(restored.parent_channel_id(), Some("canary"));
    assert!(restored.revoked_artifacts().contains("pkg-v2"));

    let mut restored_map = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), restored),
    ]);

    // Older valid signed catalog (seq 1) is rejected after restart via both promotion and offline import.
    assert_eq!(
        promote_channel_pointer(&mut restored_map, "prod", &verified1, 10_000, &[]),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 2,
            candidate_sequence: 1,
        })
    );
    let rollback_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap1.snapshot_id,
            snap1.catalog_sequence,
            snap1.expires_at_secs,
            &snap1.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let rollback_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap1.catalog_sequence,
        expires_at_secs: snap1.expires_at_secs,
        declared_catalog_digest: snap1.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: rollback_bundle_env,
        snapshot_envelope: env1,
        snapshot: snap1,
    };
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &restored_map,
            "prod",
            rollback_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 2,
            candidate_sequence: 1,
        })
    );

    // Revoked artifact remains blocked after restart even in a strictly newer catalog (seq 3).
    assert_eq!(
        promote_channel_pointer(&mut restored_map, "prod", &verified3_rev, 10_000, &[]),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-v2"),
        })
    );
    // Clean strictly newer catalog succeeds.
    promote_channel_pointer(&mut restored_map, "prod", &verified3_clean, 10_000, &[])?;
    assert_eq!(restored_map["prod"].pinned_catalog_sequence(), 3);

    // Unpromoted channel round-trips cleanly.
    let fresh = ReleaseChannel::new("staging", t.clone(), 0)?;
    assert_eq!(ReleaseChannel::restore(fresh.snapshot_state(), &t)?, fresh);

    // Restore validation rejects cross-tenant and malformed persisted state fail-closed.
    assert_eq!(
        ReleaseChannel::restore(saved.clone(), &foreign_t),
        Err(PatchError::TenantMismatch)
    );
    let mut blank_id = saved.clone();
    blank_id.channel_id = String::from("  ");
    assert_eq!(
        ReleaseChannel::restore(blank_id, &t),
        Err(PatchError::InvalidField {
            field: "channel_id",
        })
    );
    let mut self_parent = saved.clone();
    self_parent.parent_channel_id = Some(String::from("prod"));
    assert_eq!(
        ReleaseChannel::restore(self_parent, &t),
        Err(PatchError::InvalidField {
            field: "parent_channel_id",
        })
    );
    let mut blank_parent = saved.clone();
    blank_parent.parent_channel_id = Some(String::from("   "));
    assert_eq!(
        ReleaseChannel::restore(blank_parent, &t),
        Err(PatchError::InvalidField {
            field: "parent_channel_id",
        })
    );
    let mut seq_zero_with_snap = fresh.snapshot_state();
    seq_zero_with_snap.pinned_snapshot_id = String::from("dangling");
    assert_eq!(
        ReleaseChannel::restore(seq_zero_with_snap, &t),
        Err(PatchError::InvalidField {
            field: "pinned_catalog_sequence",
        })
    );
    let mut seq_zero_with_digest = fresh.snapshot_state();
    seq_zero_with_digest.pinned_catalog_digest = Some(Sha256Digest::from_bytes([1; 32]));
    assert_eq!(
        ReleaseChannel::restore(seq_zero_with_digest, &t),
        Err(PatchError::InvalidField {
            field: "pinned_catalog_sequence",
        })
    );
    let mut seq_pos_without_snap = saved.clone();
    seq_pos_without_snap.pinned_snapshot_id = String::from(" ");
    assert_eq!(
        ReleaseChannel::restore(seq_pos_without_snap, &t),
        Err(PatchError::InvalidField {
            field: "pinned_catalog_sequence",
        })
    );
    let mut seq_pos_without_digest = saved.clone();
    seq_pos_without_digest.pinned_catalog_digest = None;
    assert_eq!(
        ReleaseChannel::restore(seq_pos_without_digest, &t),
        Err(PatchError::InvalidField {
            field: "pinned_catalog_sequence",
        })
    );
    let mut blank_revocation = saved;
    blank_revocation.revoked_artifacts.insert(String::from(" "));
    assert_eq!(
        ReleaseChannel::restore(blank_revocation, &t),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        })
    );
    Ok(())
}

#[test]
fn offline_bundle_channel_scoping_version_rule_ttl_and_snapshot_sla_enforce_boundaries()
-> Result<(), PatchError> {
    let t = tenant();
    let foreign_t = TenantId::from_bytes([0xcd; 16]);
    let keys = signer_keys("catalog-scope", 0x51);
    let bundle_keys = signer_keys("bundle-scope", 0x52);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("bundle-signer")?;
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mut art1 = sample_artifact("pkg-1", "openssl", "1.0", 1_000)?;
    art1.severity = UpdateSeverity::Critical;
    let mut art2 = sample_artifact("pkg-2", "openssl", "2.0", 2_000)?;
    art2.supersedes = vec![String::from("pkg-1")];
    let mut snap = build_snapshot(vec![art1, art2])?;
    snap.created_at_secs = 2_000;
    snap.expires_at_secs = 20 * 86_400;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &keys,
    )?;
    let verified_snap =
        VerifiedCatalogSnapshot::verify(snap.clone(), &snap_env, &auth_cat, &crypto)?;

    // Offline bundle signed for `canary` cannot be imported into `prod` or with blank channel.
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "canary",
            &snap.snapshot_id,
            snap.catalog_sequence,
            snap.expires_at_secs,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let canary_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("canary"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env,
        snapshot: snap,
    };
    let prod_ch = ReleaseChannel::new("prod", t.clone(), 0)?;
    let prod_map = BTreeMap::from([(String::from("prod"), prod_ch.clone())]);
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &prod_map,
            "prod",
            canary_bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::OfflineBundleChannelMismatch {
            bundle_channel_id: String::from("canary"),
            target_channel_id: String::from("prod"),
        })
    );
    let mut blank_target = canary_bundle.clone();
    blank_target.target_channel_id = String::from("  ");
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &prod_map,
            "prod",
            blank_target,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::InvalidField {
            field: "target_channel_id",
        })
    );
    let mut tampered_target = canary_bundle;
    tampered_target.target_channel_id = String::from("prod");
    assert!(
        import_offline_catalog_bundle(
            &t,
            &prod_map,
            "prod",
            tampered_target,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        )
        .is_err()
    );

    // VersionControlRule::validate_at bounds expiry to MAX_VERSION_CONTROL_RULE_TTL_SECS.
    let now = 10_000i64;
    let max_valid_rule = VersionControlRule {
        rule_id: String::from("r-max"),
        tenant_id: t.clone(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Exclusion,
        owner: principal("sec-lead")?,
        reason: String::from("bounded hold"),
        expires_at_secs: now + i64::try_from(MAX_VERSION_CONTROL_RULE_TTL_SECS).unwrap_or(0),
    };
    assert_eq!(max_valid_rule.validate_at(now), Ok(()));
    let mut too_long = max_valid_rule.clone();
    too_long.expires_at_secs += 1;
    assert_eq!(
        too_long.validate_at(now),
        Err(PatchError::InvalidField {
            field: "expires_at_secs",
        })
    );
    let mut permanent_rule = max_valid_rule;
    permanent_rule.expires_at_secs = i64::MAX;
    assert_eq!(
        permanent_rule.validate_at(now),
        Err(PatchError::InvalidField {
            field: "expires_at_secs",
        })
    );

    // evaluate_sla_status_for_snapshot enforces channel pinning, tenant isolation, snapshot lookup, and supersession.
    let mut sla_channels = BTreeMap::from([(String::from("prod"), prod_ch)]);
    promote_channel_pointer(&mut sla_channels, "prod", &verified_snap, 10_000, &[])?;
    let sla = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 86_400,
    };
    let ep_unpatched = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_unpatched,
            &verified_snap,
            &sla_channels,
            "prod",
            "pkg-1",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_000 + 8 * 86_400,
            },
        )?,
        PatchSlaStatus::Breached {
            overdue_secs: 86_400,
        }
    );
    let ep_superseded = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::from([String::from("pkg-2")]),
    };
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_superseded,
            &verified_snap,
            &sla_channels,
            "prod",
            "pkg-1",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_000 + 8 * 86_400,
            },
        )?,
        PatchSlaStatus::Remediated
    );
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_unpatched,
            &verified_snap,
            &sla_channels,
            "prod",
            "pkg-missing",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 10_000,
            },
        ),
        Err(PatchError::ArtifactNotFound {
            artifact_id: String::from("pkg-missing"),
        })
    );
    let mut foreign_ep = ep_unpatched;
    foreign_ep.tenant_id = foreign_t;
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &foreign_ep,
            &verified_snap,
            &sla_channels,
            "prod",
            "pkg-1",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 10_000,
            },
        ),
        Err(PatchError::TenantMismatch)
    );
    assert_eq!(MAX_VERSION_CONTROL_RULE_TTL_SECS, 31_536_000);
    assert_eq!(
        u64::try_from(MAX_VERSION_CONTROL_RULE_TTL_SECS_I64),
        Ok(MAX_VERSION_CONTROL_RULE_TTL_SECS)
    );
    Ok(())
}

#[test]
fn signed_revocation_promotion_offline_import_and_unrevocation_rejection() -> Result<(), PatchError>
{
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("airgap-bundler")?;
    let cat_keys = signer_keys("catalog", 0x11);
    let bundle_keys = signer_keys("bundler", 0x62);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mk_snap = |seq: u64, arts: Vec<ArtifactEntry>| -> Result<CatalogSnapshot, PatchError> {
        let mut snap = build_snapshot(arts)?;
        snap.snapshot_id = format!("snap-rev-{seq}");
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 200_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        Ok(snap)
    };
    let mk_verified = |snap: CatalogSnapshot| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &cat_keys,
        )?;
        VerifiedCatalogSnapshot::verify(snap, &env, &auth_cat, &crypto)
    };
    let mk_bundle = |snap: CatalogSnapshot| -> Result<OfflineCatalogBundle, PatchError> {
        let snap_env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &cat_keys,
        )?;
        let bundle_env = sign_envelope(
            SignatureDomain::PatchOfflineBundle,
            encode_offline_bundle_payload(
                &t,
                "prod",
                &snap.snapshot_id,
                snap.catalog_sequence,
                snap.expires_at_secs,
                &snap.catalog_digest,
                &bundle_signer,
            )?,
            &bundle_keys,
        )?;
        Ok(OfflineCatalogBundle {
            target_channel_id: String::from("prod"),
            catalog_sequence: snap.catalog_sequence,
            expires_at_secs: snap.expires_at_secs,
            declared_catalog_digest: snap.catalog_digest,
            bundle_signer_id: bundle_signer.clone(),
            bundle_envelope: bundle_env,
            snapshot_envelope: snap_env,
            snapshot: snap,
        })
    };

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 86_400)?,
    )]);
    let art_a = sample_artifact("pkg-a", "app", "1.0", 1_000)?;
    let art_b = sample_artifact("pkg-b", "lib", "1.0", 1_000)?;
    let snap1 = mk_verified(mk_snap(1, vec![art_a.clone(), art_b.clone()])?)?;
    promote_channel_pointer(&mut channels, "prod", &snap1, 100_000, &[])?;

    // Future-dated revoked tombstone still fails closed on both promotion and offline import.
    let mut future_rev = art_a.clone();
    future_rev.revoked = true;
    future_rev.published_at_secs = 150_000;
    let future_rev_snap = mk_snap(2, vec![future_rev, art_b.clone()])?;
    assert_eq!(
        promote_channel_pointer(
            &mut channels,
            "prod",
            &mk_verified(future_rev_snap.clone())?,
            100_000,
            &[]
        ),
        Err(PatchError::FuturePublicationTimestamp {
            artifact_id: String::from("pkg-a"),
        })
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            mk_bundle(future_rev_snap)?,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 100_000,
                waivers: &[],
            },
        ),
        Err(PatchError::FuturePublicationTimestamp {
            artifact_id: String::from("pkg-a"),
        })
    );

    // Fresh signed revocation tombstone at the exact `now_secs` boundary (younger than
    // min_release_age_secs) promotes and imports immediately, atomically merging pkg-a into
    // channel.revoked_artifacts.
    let mut rev_a = art_a.clone();
    rev_a.revoked = true;
    rev_a.published_at_secs = 100_000;
    let snap2_raw = mk_snap(2, vec![rev_a.clone(), art_b.clone()])?;
    let (imported2, updated2) = import_and_promote_offline_catalog_bundle(
        &t,
        &mut channels,
        "prod",
        mk_bundle(snap2_raw)?,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_cat,
            crypto: &crypto,
            now_secs: 100_000,
            waivers: &[],
        },
    )?;
    assert_eq!(updated2, vec!["prod"]);
    assert_eq!(channels["prod"].pinned_catalog_sequence(), 2);
    assert!(channels["prod"].revoked_artifacts().contains("pkg-a"));
    assert!(!channels["prod"].revoked_artifacts().contains("pkg-b"));

    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let rep_a = evaluate_patch_eligibility(
        imported2.snapshot(),
        &channels,
        "prod",
        &ep,
        "pkg-a",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 100_000,
        },
    )?;
    assert_eq!(
        rep_a.installability,
        InstallabilityStatus::BlockedByRevocation
    );
    let rep_b = evaluate_patch_eligibility(
        imported2.snapshot(),
        &channels,
        "prod",
        &ep,
        "pkg-b",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 100_000,
        },
    )?;
    assert_eq!(rep_b.installability, InstallabilityStatus::Installable);

    // A later snapshot keeping pkg-a as revoked == true continues to import and promote.
    let art_c = sample_artifact("pkg-c", "tool", "1.0", 1_000)?;
    let snap3_raw = mk_snap(3, vec![rev_a, art_b.clone(), art_c.clone()])?;
    let imported3 = import_offline_catalog_bundle(
        &t,
        &channels,
        "prod",
        mk_bundle(snap3_raw)?,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_cat,
            crypto: &crypto,
            now_secs: 100_000,
            waivers: &[],
        },
    )?;
    promote_channel_pointer(&mut channels, "prod", imported3.snapshot(), 100_000, &[])?;
    assert_eq!(channels["prod"].pinned_catalog_sequence(), 3);
    assert!(channels["prod"].revoked_artifacts().contains("pkg-a"));

    // A subsequent snapshot attempting to un-revoke pkg-a (revoked == false) fails closed
    // on both promotion and offline import.
    let unrev_snap = mk_snap(4, vec![art_a, art_b, art_c])?;
    assert_eq!(
        promote_channel_pointer(
            &mut channels,
            "prod",
            &mk_verified(unrev_snap.clone())?,
            100_000,
            &[]
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-a"),
        })
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            mk_bundle(unrev_snap)?,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 100_000,
                waivers: &[],
            },
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-a"),
        })
    );
    assert_eq!(channels["prod"].pinned_catalog_sequence(), 3);
    Ok(())
}

#[test]
fn multi_waiver_promotion_offline_import_and_dependency_eligibility() -> Result<(), PatchError> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("airgap-bundler")?;
    let cat_keys = signer_keys("catalog", 0x11);
    let bundle_keys = signer_keys("bundler", 0x63);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mut dep = sample_artifact("pkg-urgent-dep", "libcrypto", "3.2.2", 19_500)?;
    dep.content_digest = Sha256Digest::from_bytes([0xd1; 32]);
    let mut root = sample_artifact("pkg-urgent-root", "gateway", "2.4.1", 19_600)?;
    root.content_digest = Sha256Digest::from_bytes([0xd2; 32]);
    root.dependencies.push(String::from("pkg-urgent-dep"));

    let mut snap = build_snapshot(vec![dep.clone(), root.clone()])?;
    snap.created_at_secs = 19_600;
    snap.expires_at_secs = 100_000;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &cat_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap.snapshot_id,
            snap.catalog_sequence,
            snap.expires_at_secs,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env.clone(),
        snapshot: snap.clone(),
    };
    let verified_snap =
        VerifiedCatalogSnapshot::verify(snap.clone(), &snap_env, &auth_cat, &crypto)?;

    let waiver_root = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-urgent-root"),
        content_digest: root.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("urgent zero-day gateway patch"),
        issued_at_secs: 19_600,
        expires_at_secs: 30_000,
    })?;
    let waiver_dep = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-urgent-dep"),
        content_digest: dep.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("urgent zero-day libcrypto dependency"),
        issued_at_secs: 19_600,
        expires_at_secs: 30_000,
    })?;

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 3_600)?,
    )]);
    let now = 20_000i64;

    // Only one waiver fails closed for the second immature artifact.
    assert!(matches!(
        promote_channel_pointer(&mut channels, "prod", &verified_snap, now, std::slice::from_ref(&waiver_root)),
        Err(PatchError::ReleaseAgeNotMet { artifact_id, .. }) if artifact_id == "pkg-urgent-dep"
    ));

    // Duplicate waivers for the same artifact fail closed.
    let dup_waivers = [waiver_root.clone(), waiver_root.clone()];
    assert!(matches!(
        promote_channel_pointer(&mut channels, "prod", &verified_snap, now, &dup_waivers),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    assert!(matches!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            bundle.clone(),
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: now,
                waivers: &dup_waivers,
            },
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    // Passing both distinct per-artifact waivers admits offline import, promotion, and
    // eligibility evaluation across both root and prerequisite.
    let both_waivers = [waiver_root.clone(), waiver_dep];
    let (imported, updated) = import_and_promote_offline_catalog_bundle(
        &t,
        &mut channels,
        "prod",
        bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_cat,
            crypto: &crypto,
            now_secs: now,
            waivers: &both_waivers,
        },
    )?;
    assert_eq!(updated, vec!["prod"]);

    let ep = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    assert!(matches!(
        evaluate_patch_eligibility(
            imported.snapshot(),
            &channels,
            "prod",
            &ep,
            "pkg-urgent-root",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &dup_waivers,
                now_secs: now,
            },
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    let partial = evaluate_patch_eligibility(
        imported.snapshot(),
        &channels,
        "prod",
        &ep,
        "pkg-urgent-root",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&waiver_root),
            now_secs: now,
        },
    )?;
    assert_eq!(
        partial.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("pkg-urgent-dep"),
            root_cause_artifact_id: String::from("pkg-urgent-dep"),
            root_cause_kind: DependencyBlockKind::BlockedByReleaseAge {
                observed_age_secs: 500,
                required_age_secs: 3_600,
            },
        }
    );
    let full = evaluate_patch_eligibility(
        imported.snapshot(),
        &channels,
        "prod",
        &ep,
        "pkg-urgent-root",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &both_waivers,
            now_secs: now,
        },
    )?;
    assert_eq!(full.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(full.installability, InstallabilityStatus::Installable);
    Ok(())
}

#[test]
fn max_boundary_catalog_snapshot_digest_stays_within_mcj1_budget() -> Result<(), PatchError> {
    let mut artifacts = BTreeMap::new();
    for idx in 0..MAX_CATALOG_ARTIFACTS {
        let prefix = format!("art-{idx:04}-");
        let pad_len = MAX_CATALOG_ID_BYTES.saturating_sub(prefix.len());
        let id = format!("{prefix}{}", "x".repeat(pad_len));
        debug_assert_eq!(id.len(), MAX_CATALOG_ID_BYTES);
        let mut art = sample_artifact(&id, "pkg", "1.0.0", 1_000)?;
        let mut digest_bytes = [0u8; 32];
        let le = u64::try_from(idx).unwrap_or(0).to_le_bytes();
        digest_bytes[..8].copy_from_slice(&le);
        art.content_digest = Sha256Digest::from_bytes(digest_bytes);
        artifacts.insert(id, art);
    }
    let mut snap = CatalogSnapshot {
        snapshot_id: String::from("snap-max-4096"),
        tenant_id: tenant(),
        catalog_sequence: 1,
        created_at_secs: 2_000,
        expires_at_secs: 100_000,
        metadata_source: String::from("https://catalog.example/max"),
        signer_id: principal("catalog-signer")?,
        artifacts,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
    };
    let digest1 = compute_catalog_snapshot_digest(&snap)?;
    let digest2 = compute_catalog_snapshot_digest(&snap)?;
    assert_eq!(digest1, digest2);

    // Mutating a single artifact in the 4,096-entry snapshot changes the snapshot digest.
    if let Some(last) = snap.artifacts.values_mut().next_back() {
        last.revoked = true;
    }
    let digest3 = compute_catalog_snapshot_digest(&snap)?;
    assert_ne!(digest1, digest3);
    Ok(())
}

#[test]
fn hierarchy_inheritance_tombstone_cascade_revoked_supersession_and_anchored_restore()
-> Result<(), PatchError> {
    let t = tenant();
    let mk_snap = |seq: u64, arts: Vec<ArtifactEntry>| -> Result<CatalogSnapshot, PatchError> {
        let mut snap = build_snapshot(arts)?;
        snap.snapshot_id = format!("snap-hier-{seq}");
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 20 * 86_400;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        Ok(snap)
    };

    let art_base = sample_artifact("pkg-base", "openssl", "1.0", 1_000)?;
    let mut art_sup = sample_artifact("pkg-sup", "openssl", "2.0", 1_500)?;
    art_sup.supersedes = vec![String::from("pkg-base")];
    let snap1 = verify_snapshot(mk_snap(1, vec![art_base.clone(), art_sup.clone()])?)?;

    let mut art_sup_rev = art_sup.clone();
    art_sup_rev.revoked = true;
    let snap2_tombstone = verify_snapshot(mk_snap(2, vec![art_base.clone(), art_sup_rev])?)?;

    // Build parent -> child hierarchy and promote tombstone on parent: revocations cascade
    // atomically to existing descendants.
    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    promote_channel_pointer(&mut channels, "canary", &snap1, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap1, 10_000, &[])?;

    let cascaded = promote_channel_pointer(&mut channels, "canary", &snap2_tombstone, 10_000, &[])?;
    assert_eq!(cascaded, vec!["canary", "prod"]);
    assert!(channels["canary"].revoked_artifacts().contains("pkg-sup"));
    assert!(channels["prod"].revoked_artifacts().contains("pkg-sup"));

    // Creating a late child inherits both parent's revocations and sequence floor.
    let late_child = ReleaseChannel::new_child("late-prod", &channels["canary"], 0)?;
    assert!(late_child.revoked_artifacts().contains("pkg-sup"));
    assert_eq!(late_child.inherited_sequence_floor(), 2);
    assert_eq!(late_child.effective_sequence_floor(), 2);
    channels.insert(String::from("late-prod"), late_child);
    // Late child cannot pin older sequence 1 (rollback below inherited floor 2).
    assert_eq!(
        promote_channel_pointer(&mut channels, "late-prod", &snap1, 10_000, &[]),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 2,
            candidate_sequence: 1,
        })
    );

    // Revoked superseder cannot mark pkg-base as Superseded or Remediated (either via
    // channel/ancestor revocation or via snapshot-level revoked == true).
    let ep_with_revoked_sup = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::from([String::from("pkg-sup")]),
    };
    let elig = evaluate_patch_eligibility(
        &snap1,
        &channels,
        "prod",
        &ep_with_revoked_sup,
        "pkg-base",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(elig.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(elig.installability, InstallabilityStatus::Installable);

    let sla = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 86_400,
    };
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_with_revoked_sup,
            &snap1,
            &channels,
            "prod",
            "pkg-base",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_000 + 8 * 86_400,
            },
        )?,
        PatchSlaStatus::Breached {
            overdue_secs: 86_400,
        }
    );

    // Even if the target itself is installed, if the target is revoked it is NOT Remediated.
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_with_revoked_sup,
            &snap1,
            &channels,
            "prod",
            "pkg-sup",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_500 + 8 * 86_400,
            },
        )?,
        PatchSlaStatus::Breached {
            overdue_secs: 86_400,
        }
    );

    // Snapshot-level revocation (without channel revocation) also excludes supersession.
    let mut clean_channels = BTreeMap::from([(
        String::from("clean"),
        ReleaseChannel::new("clean", t.clone(), 0)?,
    )]);
    promote_channel_pointer(&mut clean_channels, "clean", &snap2_tombstone, 10_000, &[])?;
    let elig_snap_rev = evaluate_patch_eligibility(
        &snap2_tombstone,
        &clean_channels,
        "clean",
        &ep_with_revoked_sup,
        "pkg-base",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(elig_snap_rev.applicability, ApplicabilityStatus::Applicable);

    // Anchored restore rejects persisted-state rollback and dropped revocations fail-closed.
    let saved_canary = channels["canary"].snapshot_state();
    let anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 2,
        min_sequence_floor_digest: Some(snap2_tombstone.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::from([String::from("pkg-sup")]),
        required_revoked_content_digests: BTreeSet::from([art_sup.content_digest]),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert!(ReleaseChannel::restore_anchored(saved_canary.clone(), &t, &anchor).is_ok());

    let mut rolled_back_state = saved_canary.clone();
    rolled_back_state.pinned_catalog_sequence = 1;
    rolled_back_state.pinned_catalog_digest = Some(snap1.snapshot().catalog_digest);
    rolled_back_state.observed_sequence_digests.remove(&2);
    assert_eq!(
        ReleaseChannel::restore_anchored(rolled_back_state, &t, &anchor),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 2,
            candidate_sequence: 1,
        })
    );

    let mut dropped_rev_state = saved_canary;
    dropped_rev_state.revoked_artifacts.clear();
    assert_eq!(
        ReleaseChannel::restore_anchored(dropped_rev_state, &t, &anchor),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-sup"),
        })
    );

    // Orphan parent reference fails closed during hierarchy resolution.
    let mut orphan_channels = BTreeMap::from([(
        String::from("orphan"),
        ReleaseChannel {
            channel_id: String::from("orphan"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: Some(String::from("missing-parent")),
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: false,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
    )]);
    assert!(matches!(
        promote_channel_pointer(&mut orphan_channels, "orphan", &snap1, 10_000, &[]),
        Err(PatchError::ChannelHierarchyInvalid { .. })
    ));

    // Installed non-revoked artifact evaluates as Remediated on evaluate_sla_status_for_snapshot.
    let ep_remediated = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::from([String::from("pkg-base")]),
    };
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_remediated,
            &snap1,
            &channels,
            "prod",
            "pkg-base",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_000 + 8 * 86_400,
            },
        )?,
        PatchSlaStatus::Remediated
    );

    // Snapshot tenant mismatch with matching channel/endpoint tenant fails closed as TenantMismatch.
    let other_tenant = TenantId::from_bytes([0x20; 16]);
    let mut other_snap_raw = mk_snap(1, vec![art_base.clone()])?;
    other_snap_raw.tenant_id = other_tenant.clone();
    other_snap_raw.catalog_digest = compute_catalog_snapshot_digest(&other_snap_raw)?;
    let other_verifier = DeterministicPatchVerifier;
    let other_crypto = test_crypto_context(&other_verifier);
    let other_signer = principal("catalog-signer")?;
    let other_keys = signer_keys("catalog-other", 0x77);
    let other_auth = [AuthorizedSigner {
        tenant_id: &other_tenant,
        principal_id: &other_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &other_keys,
    }];
    let other_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&other_snap_raw)?,
        &other_keys,
    )?;
    let other_snap =
        VerifiedCatalogSnapshot::verify(other_snap_raw, &other_env, &other_auth, &other_crypto)?;
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep_remediated,
            &other_snap,
            &channels,
            "prod",
            "pkg-base",
            &PatchSlaEvaluationContext {
                sla_policy: &sla,
                active_decision: None,
                now_secs: 1_000 + 8 * 86_400,
            },
        ),
        Err(PatchError::TenantMismatch)
    );
    Ok(())
}

#[test]
fn offline_bundle_import_enforces_exact_ancestor_sequence_floor_boundary() -> Result<(), PatchError>
{
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("airgap-bundler")?;
    let cat_keys = signer_keys("catalog", 0x11);
    let bundle_keys = signer_keys("bundler", 0x64);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mk_snap = |seq: u64| -> Result<CatalogSnapshot, PatchError> {
        let mut snap = build_snapshot(vec![sample_artifact(
            "pkg-floor",
            "openssl",
            &format!("1.0.{seq}"),
            1_000,
        )?])?;
        snap.snapshot_id = format!("snap-floor-{seq}");
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 200_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        Ok(snap)
    };
    let mk_verified = |snap: CatalogSnapshot| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &cat_keys,
        )?;
        VerifiedCatalogSnapshot::verify(snap, &env, &auth_cat, &crypto)
    };
    let mk_bundle =
        |target_channel: &str, snap: CatalogSnapshot| -> Result<OfflineCatalogBundle, PatchError> {
            let snap_env = sign_envelope(
                SignatureDomain::PatchCatalogSnapshot,
                encode_catalog_snapshot_payload(&snap)?,
                &cat_keys,
            )?;
            let bundle_env = sign_envelope(
                SignatureDomain::PatchOfflineBundle,
                encode_offline_bundle_payload(
                    &t,
                    target_channel,
                    &snap.snapshot_id,
                    snap.catalog_sequence,
                    snap.expires_at_secs,
                    &snap.catalog_digest,
                    &bundle_signer,
                )?,
                &bundle_keys,
            )?;
            Ok(OfflineCatalogBundle {
                target_channel_id: target_channel.to_owned(),
                catalog_sequence: snap.catalog_sequence,
                expires_at_secs: snap.expires_at_secs,
                declared_catalog_digest: snap.catalog_digest,
                bundle_signer_id: bundle_signer.clone(),
                bundle_envelope: bundle_env,
                snapshot_envelope: snap_env,
                snapshot: snap,
            })
        };

    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    // Pin child at sequence 5, then advance parent to sequence 10 so ancestor_sequence_floor == 10.
    let snap5 = mk_verified(mk_snap(5)?)?;
    let snap10 = mk_verified(mk_snap(10)?)?;
    promote_channel_pointer(&mut channels, "canary", &snap5, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap5, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "canary", &snap10, 10_000, &[])?;

    // Candidate sequence 9 (< ancestor floor 10) fails closed as CatalogSequenceRollback.
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            mk_bundle("prod", mk_snap(9)?)?,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 10,
            candidate_sequence: 9,
        })
    );

    // Candidate sequence 10 (exact equality with ancestor floor 10, > pinned 5) is admitted.
    let imported = import_offline_catalog_bundle(
        &t,
        &channels,
        "prod",
        mk_bundle("prod", mk_snap(10)?)?,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_bundle,
            authorized_catalog_signers: &auth_cat,
            crypto: &crypto,
            now_secs: 10_000,
            waivers: &[],
        },
    )?;
    assert_eq!(imported.snapshot().snapshot().catalog_sequence, 10);
    Ok(())
}

#[test]
fn catalog_snapshot_digest_applies_registered_domain_tags_to_entries_and_root()
-> Result<(), PatchError> {
    let snap = build_snapshot(vec![sample_artifact("pkg-a", "openssl", "3.0.14", 1_000)?])?;
    let digest = compute_catalog_snapshot_digest(&snap)?;

    // Recompute independently using the registered domain tags and verify exact equality,
    // and verify divergence from unseparated raw SHA-256 on both layers.
    let mut raw_artifacts_hasher =
        Sha256DomainHasher::try_new(DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG)?;
    let mut domain_artifacts_hasher =
        Sha256DomainHasher::try_new(DOMAIN_PATCH_CATALOG_ARTIFACTS_ROOT_SHA256_TAG)?;
    let count_u64 = u64::try_from(snap.artifacts.len())
        .map_err(|_| PatchError::InvalidField { field: "artifacts" })?;
    raw_artifacts_hasher.try_update(&count_u64.to_be_bytes())?;
    domain_artifacts_hasher.try_update(&count_u64.to_be_bytes())?;
    for (key, entry) in &snap.artifacts {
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
        let key_len = u64::try_from(key.len()).map_err(|_| PatchError::InvalidField {
            field: "artifact_id",
        })?;
        let raw_art = munio_crypto::digest::try_sha256(art_canonical.as_bytes())?;
        let dom_art = try_sha256_domain(
            DOMAIN_PATCH_CATALOG_ARTIFACT_ENTRY_SHA256_TAG,
            art_canonical.as_bytes(),
        )?;
        assert_ne!(raw_art, dom_art);
        raw_artifacts_hasher.try_update(&key_len.to_be_bytes())?;
        raw_artifacts_hasher.try_update(key.as_bytes())?;
        raw_artifacts_hasher.try_update(raw_art.as_bytes())?;
        domain_artifacts_hasher.try_update(&key_len.to_be_bytes())?;
        domain_artifacts_hasher.try_update(key.as_bytes())?;
        domain_artifacts_hasher.try_update(dom_art.as_bytes())?;
    }
    let raw_root = raw_artifacts_hasher.try_finalize()?;
    let dom_root = domain_artifacts_hasher.try_finalize()?;
    assert_ne!(raw_root, dom_root);

    let build_root_json = |artifacts_root_digest: Sha256Digest| -> Result<String, PatchError> {
        let mut root = BTreeMap::new();
        root.insert(
            String::from("schema"),
            JsonValue::String(String::from("munio.patch.catalog-snapshot-content.v1")),
        );
        root.insert(
            String::from("snapshot_id"),
            JsonValue::String(snap.snapshot_id.clone()),
        );
        root.insert(
            String::from("tenant_id"),
            JsonValue::String(snap.tenant_id.as_str().to_owned()),
        );
        root.insert(
            String::from("catalog_sequence"),
            JsonValue::String(snap.catalog_sequence.to_string()),
        );
        root.insert(
            String::from("created_at_secs"),
            JsonValue::String(snap.created_at_secs.to_string()),
        );
        root.insert(
            String::from("expires_at_secs"),
            JsonValue::String(snap.expires_at_secs.to_string()),
        );
        root.insert(
            String::from("signer_id"),
            JsonValue::String(snap.signer_id.as_str().to_owned()),
        );
        root.insert(
            String::from("metadata_source"),
            JsonValue::String(snap.metadata_source.clone()),
        );
        root.insert(
            String::from("artifact_count"),
            JsonValue::String(snap.artifacts.len().to_string()),
        );
        root.insert(
            String::from("artifacts_root_digest"),
            JsonValue::String(artifacts_root_digest.to_hex()),
        );
        Ok(JsonValue::Object(root).to_canonical_string()?)
    };
    let dom_canonical = build_root_json(dom_root)?;
    let expected = try_sha256_domain(
        DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG,
        dom_canonical.as_bytes(),
    )?;
    assert_eq!(digest, expected);
    assert_ne!(
        digest,
        munio_crypto::digest::try_sha256(dom_canonical.as_bytes())?
    );
    let raw_entry_canonical = build_root_json(raw_root)?;
    assert_ne!(
        digest,
        try_sha256_domain(
            DOMAIN_PATCH_CATALOG_SNAPSHOT_CONTENT_SHA256_TAG,
            raw_entry_canonical.as_bytes(),
        )?
    );
    Ok(())
}

#[test]
fn installed_revoked_dependency_blocks_eligibility_across_all_revocation_sources()
-> Result<(), PatchError> {
    let t = tenant();
    let dep_digest = Sha256Digest::from_bytes([0x44; 32]);
    let mut dep_clean = sample_artifact("dep-lib", "libcrypto", "1.0.0", 1_000)?;
    dep_clean.content_digest = dep_digest;
    let mut target = sample_artifact("app-target", "app", "2.0.0", 1_000)?;
    target.dependencies = vec![String::from("dep-lib")];
    target.content_digest = Sha256Digest::from_bytes([0x55; 32]);

    let snap_clean = verify_snapshot(build_snapshot(vec![dep_clean.clone(), target.clone()])?)?;

    let ep_with_dep_installed = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::from([String::from("dep-lib")]),
    };

    // 1) Snapshot-level revocation on an already-installed prerequisite blocks eligibility.
    let mut dep_revoked = dep_clean.clone();
    dep_revoked.revoked = true;
    let snap_dep_rev = verify_snapshot(build_snapshot(vec![dep_revoked, target.clone()])?)?;
    let mut ch_snap = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    promote_channel_pointer(&mut ch_snap, "prod", &snap_dep_rev, 10_000, &[])?;
    let report_snap = evaluate_patch_eligibility(
        &snap_dep_rev,
        &ch_snap,
        "prod",
        &ep_with_dep_installed,
        "app-target",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(report_snap.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        report_snap.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-lib"),
            root_cause_artifact_id: String::from("dep-lib"),
            root_cause_kind: DependencyBlockKind::BlockedByRevocation,
        }
    );

    // 2) Channel/ancestor artifact-ID revocation on an already-installed prerequisite blocks.
    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut ch_hier = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    promote_channel_pointer(&mut ch_hier, "canary", &snap_clean, 10_000, &[])?;
    promote_channel_pointer(&mut ch_hier, "prod", &snap_clean, 10_000, &[])?;
    // Baseline without revocation: installed clean dependency makes target installable.
    let ok_report = evaluate_patch_eligibility(
        &snap_clean,
        &ch_hier,
        "prod",
        &ep_with_dep_installed,
        "app-target",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(ok_report.installability, InstallabilityStatus::Installable);

    let cascaded_id = cascade_revocation(&mut ch_hier, "canary", "dep-lib")?;
    assert_eq!(cascaded_id, vec!["canary", "prod"]);
    let report_chan = evaluate_patch_eligibility(
        &snap_clean,
        &ch_hier,
        "prod",
        &ep_with_dep_installed,
        "app-target",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(
        report_chan.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-lib"),
            root_cause_artifact_id: String::from("dep-lib"),
            root_cause_kind: DependencyBlockKind::BlockedByRevocation,
        }
    );

    // 3) Channel content-digest revocation on an already-installed prerequisite also blocks.
    let canary2 = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod2 = ReleaseChannel::new_child("prod", &canary2, 0)?;
    let mut ch_digest = BTreeMap::from([
        (String::from("canary"), canary2),
        (String::from("prod"), prod2),
    ]);
    promote_channel_pointer(&mut ch_digest, "canary", &snap_clean, 10_000, &[])?;
    promote_channel_pointer(&mut ch_digest, "prod", &snap_clean, 10_000, &[])?;
    let cascaded_digest = cascade_content_digest_revocation(&mut ch_digest, "canary", dep_digest)?;
    assert_eq!(cascaded_digest, vec!["canary", "prod"]);
    assert!(
        ch_digest["prod"]
            .revoked_content_digests()
            .contains(&dep_digest)
    );
    let report_digest = evaluate_patch_eligibility(
        &snap_clean,
        &ch_digest,
        "prod",
        &ep_with_dep_installed,
        "app-target",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: 10_000,
        },
    )?;
    assert_eq!(
        report_digest.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-lib"),
            root_cause_artifact_id: String::from("dep-lib"),
            root_cause_kind: DependencyBlockKind::BlockedByRevocation,
        }
    );
    Ok(())
}

#[test]
fn equal_sequence_digest_equivocation_and_content_digest_revocation_fail_closed()
-> Result<(), PatchError> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_signer = principal("catalog-signer")?;
    let bundle_signer = principal("airgap-bundler")?;
    let cat_keys = signer_keys("catalog", 0x11);
    let bundle_keys = signer_keys("bundler", 0x64);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mk_snap =
        |id: &str, seq: u64, arts: Vec<ArtifactEntry>| -> Result<CatalogSnapshot, PatchError> {
            let mut snap = build_snapshot(arts)?;
            snap.snapshot_id = id.to_owned();
            snap.catalog_sequence = seq;
            snap.created_at_secs = 2_000;
            snap.expires_at_secs = 200_000;
            snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
            Ok(snap)
        };
    let mk_bundle =
        |target_channel: &str, snap: CatalogSnapshot| -> Result<OfflineCatalogBundle, PatchError> {
            let snap_env = sign_envelope(
                SignatureDomain::PatchCatalogSnapshot,
                encode_catalog_snapshot_payload(&snap)?,
                &cat_keys,
            )?;
            let bundle_env = sign_envelope(
                SignatureDomain::PatchOfflineBundle,
                encode_offline_bundle_payload(
                    &t,
                    target_channel,
                    &snap.snapshot_id,
                    snap.catalog_sequence,
                    snap.expires_at_secs,
                    &snap.catalog_digest,
                    &bundle_signer,
                )?,
                &bundle_keys,
            )?;
            Ok(OfflineCatalogBundle {
                target_channel_id: target_channel.to_owned(),
                catalog_sequence: snap.catalog_sequence,
                expires_at_secs: snap.expires_at_secs,
                declared_catalog_digest: snap.catalog_digest,
                bundle_signer_id: bundle_signer.clone(),
                bundle_envelope: bundle_env,
                snapshot_envelope: snap_env,
                snapshot: snap,
            })
        };

    let mut a1 = sample_artifact("pkg-v1", "openssl", "1.0.0", 1_000)?;
    a1.content_digest = Sha256Digest::from_bytes([0x11; 32]);
    let mut a2 = sample_artifact("pkg-v2", "openssl", "2.0.0", 1_000)?;
    a2.content_digest = Sha256Digest::from_bytes([0x22; 32]);
    let mut a2_equiv = sample_artifact("pkg-v2", "openssl", "2.0.0-alt", 1_000)?;
    a2_equiv.content_digest = Sha256Digest::from_bytes([0x33; 32]);

    let snap1 = verify_snapshot(mk_snap("snap-1", 1, vec![a1])?)?;
    let snap2_parent = mk_snap("snap-2-parent", 2, vec![a2.clone()])?;
    let snap2_parent_v = verify_snapshot(snap2_parent.clone())?;
    let snap2_equiv_raw = mk_snap("snap-2-equiv", 2, vec![a2_equiv])?;
    let snap2_equiv_v = verify_snapshot(snap2_equiv_raw.clone())?;
    assert_ne!(
        snap2_parent_v.snapshot().catalog_digest,
        snap2_equiv_v.snapshot().catalog_digest
    );

    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    promote_channel_pointer(&mut channels, "canary", &snap1, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap1, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "canary", &snap2_parent_v, 10_000, &[])?;
    assert_eq!(channels["prod"].inherited_sequence_floor(), 2);
    assert_eq!(
        channels["prod"].inherited_sequence_floor_digest(),
        Some(snap2_parent_v.snapshot().catalog_digest)
    );
    assert_eq!(
        channels["prod"].effective_sequence_floor_digest(),
        Some(snap2_parent_v.snapshot().catalog_digest)
    );

    // Child at sequence 1 cannot promote an equivocating snapshot at parent's sequence 2.
    assert_eq!(
        promote_channel_pointer(&mut channels, "prod", &snap2_equiv_v, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            mk_bundle("prod", snap2_equiv_raw)?,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Legitimate equal-sequence promotion matching parent's digest succeeds.
    promote_channel_pointer(&mut channels, "prod", &snap2_parent_v, 10_000, &[])?;
    assert_eq!(channels["prod"].pinned_catalog_sequence(), 2);

    // Durable restore enforces inherited floor digest consistency and anchored digest match.
    let mut bad_state = channels["prod"].snapshot_state();
    bad_state.inherited_sequence_floor_digest = None;
    assert_eq!(
        ReleaseChannel::restore(bad_state, &t),
        Err(PatchError::InvalidField {
            field: "inherited_sequence_floor",
        })
    );
    let mut conflict_state = channels["prod"].snapshot_state();
    conflict_state.inherited_sequence_floor_digest = Some(snap2_equiv_v.snapshot().catalog_digest);
    assert_eq!(
        ReleaseChannel::restore(conflict_state, &t),
        Err(PatchError::SequenceDigestEquivocation)
    );
    let wrong_digest_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 2,
        min_sequence_floor_digest: Some(snap2_equiv_v.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(
            channels["prod"].snapshot_state(),
            &t,
            &wrong_digest_anchor,
        ),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Revoke a2 via tombstone at sequence 3, then attempt to republish the same payload
    // content_digest under a brand-new artifact_id at sequence 4 -> rejected fail-closed!
    let mut a2_tomb = a2.clone();
    a2_tomb.revoked = true;
    let snap3_tomb = verify_snapshot(mk_snap("snap-3-tomb", 3, vec![a2_tomb.clone()])?)?;
    promote_channel_pointer(&mut channels, "canary", &snap3_tomb, 10_000, &[])?;
    assert!(
        channels["prod"]
            .revoked_content_digests()
            .contains(&a2.content_digest)
    );

    // Anchored restore rejects dropped revoked_content_digests.
    let digest_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 3,
        min_sequence_floor_digest: Some(snap3_tomb.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::from([String::from("pkg-v2")]),
        required_revoked_content_digests: BTreeSet::from([a2.content_digest]),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    let mut dropped_digest_state = channels["canary"].snapshot_state();
    dropped_digest_state.revoked_content_digests.clear();
    assert_eq!(
        ReleaseChannel::restore_anchored(dropped_digest_state, &t, &digest_anchor),
        Err(PatchError::RevokedContentDigestMissing {
            content_digest: a2.content_digest,
        })
    );

    let mut a2_renamed = sample_artifact("pkg-v2-renamed", "openssl", "2.0.1", 1_000)?;
    a2_renamed.content_digest = a2.content_digest;
    let snap4_repub_raw = mk_snap("snap-4-repub", 4, vec![a2_renamed.clone()])?;
    let snap4_repub_v = verify_snapshot(snap4_repub_raw.clone())?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "canary", &snap4_repub_v, 10_000, &[]),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-v2-renamed"),
        })
    );
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            mk_bundle("prod", snap4_repub_raw)?,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_bundle,
                authorized_catalog_signers: &auth_cat,
                crypto: &crypto,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-v2-renamed"),
        })
    );

    // Intra-snapshot equivocation (revoked tombstone + un-revoked alias with identical
    // content_digest in the same snapshot) is also rejected on a fresh channel.
    let snap_intra = verify_snapshot(mk_snap("snap-intra", 1, vec![a2_tomb, a2_renamed])?)?;
    let mut fresh_ch =
        BTreeMap::from([(String::from("fresh"), ReleaseChannel::new("fresh", t, 0)?)]);
    assert_eq!(
        promote_channel_pointer(&mut fresh_ch, "fresh", &snap_intra, 10_000, &[]),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-v2-renamed"),
        })
    );
    Ok(())
}

#[test]
fn invalid_or_expired_waiver_blocks_only_matching_artifact_without_aborting_eligibility()
-> Result<(), PatchError> {
    let t = tenant();
    let now = 20_000;
    let art_young = sample_artifact("pkg-young", "nginx", "1.27.0", now - 300)?;
    let art_mature = sample_artifact("pkg-mature", "curl", "8.10.0", now - 10_000)?;
    let snap = build_snapshot(vec![art_young.clone(), art_mature])?;
    let verified_snap = verify_snapshot(snap.clone())?;

    let mut ch = ReleaseChannel::new("prod", t.clone(), 3_600)?;
    ch.pinned_snapshot_id = snap.snapshot_id.clone();
    ch.pinned_catalog_digest = Some(snap.catalog_digest);
    ch.pinned_catalog_sequence = snap.catalog_sequence;
    let channels = BTreeMap::from([(String::from("prod"), ch)]);

    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    // Expired waiver matching pkg-young maps to BlockedByReleaseAge instead of aborting.
    let expired_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-young"),
        content_digest: art_young.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("short emergency window"),
        issued_at_secs: now - 1_000,
        expires_at_secs: now - 1,
    })?;
    let rep_expired = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &ep,
        "pkg-young",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&expired_waiver),
            now_secs: now,
        },
    )?;
    assert_eq!(rep_expired.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        rep_expired.installability,
        InstallabilityStatus::BlockedByReleaseAge {
            observed_age_secs: 300,
            required_age_secs: 3_600,
        }
    );

    // Wrong-channel waiver for pkg-young also degrades cleanly to BlockedByReleaseAge while
    // unrelated pkg-mature remains Installable with the same waiver slice.
    let wrong_channel_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t,
        channel_id: String::from("canary"),
        snapshot_id: snap.snapshot_id,
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-young"),
        content_digest: art_young.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("canary only"),
        issued_at_secs: now - 500,
        expires_at_secs: now + 3_600,
    })?;
    let rep_wrong_chan = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &ep,
        "pkg-young",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&wrong_channel_waiver),
            now_secs: now,
        },
    )?;
    assert_eq!(
        rep_wrong_chan.installability,
        InstallabilityStatus::BlockedByReleaseAge {
            observed_age_secs: 300,
            required_age_secs: 3_600,
        }
    );
    let rep_mature = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &ep,
        "pkg-mature",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&wrong_channel_waiver),
            now_secs: now,
        },
    )?;
    assert_eq!(rep_mature.installability, InstallabilityStatus::Installable);
    Ok(())
}

#[test]
fn channel_promotion_enforces_descendant_pin_digest_and_preserves_higher_floor()
-> Result<(), PatchError> {
    let t = tenant();
    let make_snap = |id: &str, seq: u64, byte: u8| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let mut art = sample_artifact(&format!("pkg-{id}"), "openssl", "1.0.0", 1_000)?;
        art.content_digest = Sha256Digest::from_bytes([byte; 32]);
        let mut snap = build_snapshot(vec![art])?;
        snap.snapshot_id = id.to_owned();
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 200_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        verify_snapshot(snap)
    };

    let snap2_a = make_snap("s2a", 2, 0x21)?;
    let snap2_b = make_snap("s2b", 2, 0x22)?;
    let snap5 = make_snap("s5", 5, 0x55)?;

    // Descendant pinned at (2, snap2_a): promoting parent to equivocating (2, snap2_b) fails,
    // while promoting parent to matching (2, snap2_a) succeeds.
    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    promote_channel_pointer(&mut channels, "prod", &snap2_a, 10_000, &[])?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "canary", &snap2_b, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    promote_channel_pointer(&mut channels, "canary", &snap2_a, 10_000, &[])?;
    assert_eq!(channels["prod"].inherited_sequence_floor(), 2);
    assert_eq!(
        channels["prod"].inherited_sequence_floor_digest(),
        Some(snap2_a.snapshot().catalog_digest)
    );

    // Multi-level hierarchy: conflicting ancestor digests at the same sequence fail closed,
    // and a descendant with a higher existing inherited floor retains its higher floor/digest
    // when its parent promotes to a lower sequence.
    let root = ReleaseChannel::new("root", t.clone(), 0)?;
    let mid = ReleaseChannel::new_child("mid", &root, 0)?;
    let mut leaf = ReleaseChannel::new_child("leaf", &mid, 0)?;
    leaf.inherited_sequence_floor = 5;
    leaf.inherited_sequence_floor_digest = Some(snap5.snapshot().catalog_digest);
    let mut three_tier = BTreeMap::from([
        (String::from("root"), root),
        (String::from("mid"), mid),
        (String::from("leaf"), leaf),
    ]);
    promote_channel_pointer(&mut three_tier, "root", &snap2_a, 10_000, &[])?;
    assert_eq!(three_tier["leaf"].inherited_sequence_floor(), 5);
    assert_eq!(
        three_tier["leaf"].inherited_sequence_floor_digest(),
        Some(snap5.snapshot().catalog_digest)
    );

    // Inject conflicting digest on mid at sequence 2 while root is pinned at (2, snap2_a).
    if let Some(mid_mut) = three_tier.get_mut("mid") {
        mid_mut.pinned_snapshot_id = snap2_b.snapshot().snapshot_id.clone();
        mid_mut.pinned_catalog_sequence = 2;
        mid_mut.pinned_catalog_digest = Some(snap2_b.snapshot().catalog_digest);
    }
    assert_eq!(
        promote_channel_pointer(&mut three_tier, "leaf", &snap5, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    Ok(())
}

#[test]
fn sibling_channel_equivocation_rejected_and_cross_tenant_isolated() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0xBB; 16]);
    let make_snap = |tenant_id: TenantId,
                     id: &str,
                     seq: u64,
                     byte: u8|
     -> Result<
        (
            CatalogSnapshot,
            CoSignatureEnvelope,
            VerifiedCatalogSnapshot,
        ),
        PatchError,
    > {
        let mut art = sample_artifact(&format!("pkg-{id}"), "openssl", "1.0.0", 1_000)?;
        art.content_digest = Sha256Digest::from_bytes([byte; 32]);
        let mut snap = build_snapshot(vec![art])?;
        snap.tenant_id = tenant_id.clone();
        snap.snapshot_id = id.to_owned();
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 200_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        let payload = encode_catalog_snapshot_payload(&snap)?;
        let verifier = DeterministicPatchVerifier;
        let keys = signer_keys("sib-cat", 0x11);
        let env = sign_envelope(SignatureDomain::PatchCatalogSnapshot, payload, &keys)?;
        let signers = [AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &snap.signer_id,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &keys,
        }];
        let ctx = test_crypto_context(&verifier);
        let verified = VerifiedCatalogSnapshot::verify(snap.clone(), &env, &signers, &ctx)?;
        Ok((snap, env, verified))
    };

    let (_, _, snap2_a) = make_snap(t1.clone(), "sib-a", 2, 0x41)?;
    let (snap2_b_raw, snap2_b_env, snap2_b) = make_snap(t1.clone(), "sib-b", 2, 0x42)?;
    let (_, _, snap2_other_tenant) = make_snap(t2.clone(), "other-t", 2, 0x99)?;

    // Two unrelated sibling channels in the same tenant cannot accept equivocating digests at
    // the same sequence, while another tenant's channel at sequence 2 is completely isolated.
    let ch_a = ReleaseChannel::new("chan-a", t1.clone(), 0)?;
    let ch_b = ReleaseChannel::new("chan-b", t1.clone(), 0)?;
    let ch_other = ReleaseChannel::new("chan-other", t2, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("chan-a"), ch_a),
        (String::from("chan-b"), ch_b),
        (String::from("chan-other"), ch_other),
    ]);
    promote_channel_pointer(&mut channels, "chan-a", &snap2_a, 10_000, &[])?;
    promote_channel_pointer(
        &mut channels,
        "chan-other",
        &snap2_other_tenant,
        10_000,
        &[],
    )?;

    let before = channels.clone();
    assert_eq!(
        promote_channel_pointer(&mut channels, "chan-b", &snap2_b, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    assert_eq!(channels, before);

    // Offline bundle import into sibling channel chan-b at equivocating (2, snap2_b) is also
    // rejected before any promotion.
    let bundle_signer = principal("airgap-packager")?;
    let bundle_payload = encode_offline_bundle_payload(
        &t1,
        "chan-b",
        &snap2_b_raw.snapshot_id,
        2,
        150_000,
        &snap2_b_raw.catalog_digest,
        &bundle_signer,
    )?;
    let verifier = DeterministicPatchVerifier;
    let bundle_keys = signer_keys("sib-bundle", 0x31);
    let cat_keys = signer_keys("sib-cat", 0x11);
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        bundle_payload,
        &bundle_keys,
    )?;
    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("chan-b"),
        catalog_sequence: 2,
        expires_at_secs: 150_000,
        declared_catalog_digest: snap2_b_raw.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap2_b_env,
        snapshot: snap2_b_raw.clone(),
    };
    let bundle_signers = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let catalog_signers = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &snap2_b_raw.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let ctx = test_crypto_context(&verifier);
    assert_eq!(
        import_offline_catalog_bundle(
            &t1,
            &channels,
            "chan-b",
            bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &bundle_signers,
                authorized_catalog_signers: &catalog_signers,
                crypto: &ctx,
                now_secs: 10_000,
                waivers: &[],
            },
        ),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Promoting chan-b to the matching (2, snap2_a) succeeds.
    promote_channel_pointer(&mut channels, "chan-b", &snap2_a, 10_000, &[])?;
    assert_eq!(
        channels["chan-b"].pinned_catalog_digest(),
        Some(snap2_a.snapshot().catalog_digest)
    );
    Ok(())
}

#[test]
fn channel_revocation_sets_enforce_bounds_and_id_syntax_atomically() -> Result<(), PatchError> {
    let t = tenant();
    let full_artifacts: BTreeSet<String> = (0..MAX_CHANNEL_REVOKED_ARTIFACTS)
        .map(|idx| format!("rev-{idx:04}"))
        .collect();
    let full_digests: BTreeSet<Sha256Digest> = (0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
        .map(|idx| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            Sha256Digest::from_bytes(bytes)
        })
        .collect();

    // ReleaseChannel::restore accepts exact limits and rejects limit + 1, untrimmed IDs, and
    // oversized IDs.
    let base_state = ReleaseChannelState {
        channel_id: String::from("prod"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: full_artifacts.clone(),
        revoked_content_digests: full_digests.clone(),
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    assert!(ReleaseChannel::restore(base_state.clone(), &t).is_ok());

    let mut over_art = base_state.clone();
    over_art
        .revoked_artifacts
        .insert(String::from("rev-overflow"));
    assert_eq!(
        ReleaseChannel::restore(over_art, &t),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );

    let mut over_dig = base_state.clone();
    over_dig
        .revoked_content_digests
        .insert(Sha256Digest::from_bytes([0xFF; 32]));
    assert_eq!(
        ReleaseChannel::restore(over_dig, &t),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests"
        })
    );

    let mut untrimmed = base_state.clone();
    untrimmed.revoked_artifacts = BTreeSet::from([String::from(" padded-id ")]);
    assert_eq!(
        ReleaseChannel::restore(untrimmed, &t),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );

    let mut too_long = base_state;
    too_long.revoked_artifacts = BTreeSet::from(["a".repeat(MAX_CATALOG_ID_BYTES + 1)]);
    assert_eq!(
        ReleaseChannel::restore(too_long, &t),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );

    // cascade_revocation & cascade_content_digest_revocation enforce bounds atomically across
    // root and descendants without mutating root when a descendant is already full.
    let parent = ReleaseChannel::new("parent", t.clone(), 0)?;
    let mut child = ReleaseChannel::new_child("child", &parent, 0)?;
    child.revoked_artifacts = full_artifacts;
    child.revoked_content_digests = full_digests;
    let mut channels = BTreeMap::from([
        (String::from("parent"), parent),
        (String::from("child"), child),
    ]);

    // Reject untrimmed / oversized artifact IDs in cascade_revocation.
    assert_eq!(
        cascade_revocation(&mut channels, "parent", " bad "),
        Err(PatchError::InvalidField {
            field: "artifact_id"
        })
    );
    assert_eq!(
        cascade_revocation(
            &mut channels,
            "parent",
            &"b".repeat(MAX_CATALOG_ID_BYTES + 1)
        ),
        Err(PatchError::InvalidField {
            field: "artifact_id"
        })
    );

    // Descendant at exact cap rejects new artifact revocation without mutating parent.
    let before = channels.clone();
    assert_eq!(
        cascade_revocation(&mut channels, "parent", "brand-new-rev"),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );
    assert_eq!(channels, before);

    // Idempotent re-revocation of an artifact already present in child succeeds.
    assert!(cascade_revocation(&mut channels, "parent", "rev-0000").is_ok());
    assert!(channels["parent"].revoked_artifacts().contains("rev-0000"));

    // Descendant at exact cap rejects new content-digest revocation without mutating parent.
    let before_dig = channels.clone();
    let new_digest = Sha256Digest::from_bytes([0xFE; 32]);
    assert_eq!(
        cascade_content_digest_revocation(&mut channels, "parent", new_digest),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests"
        })
    );
    assert_eq!(channels, before_dig);

    // Idempotent re-revocation of an existing content digest succeeds.
    let existing_digest = Sha256Digest::from_bytes([0u8; 32]);
    assert!(cascade_content_digest_revocation(&mut channels, "parent", existing_digest).is_ok());

    // promote_channel_pointer quarantines a saturated descendant channel rather than allowing
    // descendant saturation to DoS-block parent promotion.
    let mut revoked_art = sample_artifact("brand-new-revoked-art", "openssl", "1.0.1", 1_000)?;
    revoked_art.revoked = true;
    revoked_art.content_digest = Sha256Digest::from_bytes([0xFD; 32]);
    let mut snap = build_snapshot(vec![revoked_art])?;
    snap.catalog_sequence = 1;
    snap.created_at_secs = 2_000;
    snap.expires_at_secs = 200_000;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let verified_snap = verify_snapshot(snap)?;

    let mut quarantine_channels = channels.clone();
    assert_eq!(
        promote_channel_pointer(
            &mut quarantine_channels,
            "parent",
            &verified_snap,
            10_000,
            &[],
        ),
        Ok(vec![String::from("child"), String::from("parent")])
    );
    assert!(
        quarantine_channels["parent"]
            .revoked_artifacts()
            .contains("brand-new-revoked-art")
    );
    assert!(quarantine_channels["child"].is_revocation_quarantined());
    assert!(
        quarantine_channels["child"]
            .pending_quarantined_artifacts()
            .contains("brand-new-revoked-art")
    );

    // Root channel itself at exact cap rejects a snapshot carrying a brand-new revoked artifact
    // atomically without mutating channels, while allowing idempotent re-revocations.
    let child_arts = channels["child"].revoked_artifacts.clone();
    let child_digs = channels["child"].revoked_content_digests.clone();
    if let Some(parent_ch) = channels.get_mut("parent") {
        parent_ch.revoked_artifacts = child_arts;
        parent_ch.revoked_content_digests = child_digs;
    }
    let before_root_promote = channels.clone();
    assert_eq!(
        promote_channel_pointer(&mut channels, "parent", &verified_snap, 10_000, &[]),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );
    assert_eq!(channels, before_root_promote);
    assert!(cascade_revocation(&mut channels, "parent", "rev-0000").is_ok());
    assert_eq!(
        cascade_revocation(&mut channels, "parent", "brand-new-root-rev"),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts"
        })
    );
    assert!(cascade_content_digest_revocation(&mut channels, "parent", existing_digest).is_ok());
    assert_eq!(
        cascade_content_digest_revocation(&mut channels, "parent", new_digest),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests"
        })
    );

    // Promoting a snapshot whose revoked artifact ID and content digest are ALREADY present
    // succeeds even when both sets are at exact cap (exact-cap union + idempotence).
    let mut already_revoked_art = sample_artifact("rev-0000", "openssl", "1.0.0", 1_000)?;
    already_revoked_art.revoked = true;
    already_revoked_art.content_digest = existing_digest;
    let mut idempotent_snap = build_snapshot(vec![already_revoked_art])?;
    idempotent_snap.catalog_sequence = 1;
    idempotent_snap.created_at_secs = 2_000;
    idempotent_snap.expires_at_secs = 200_000;
    idempotent_snap.catalog_digest = compute_catalog_snapshot_digest(&idempotent_snap)?;
    let verified_idempotent = verify_snapshot(idempotent_snap)?;
    assert!(
        promote_channel_pointer(&mut channels, "parent", &verified_idempotent, 10_000, &[]).is_ok()
    );

    // Promoting a snapshot that stays within artifact revocation cap (already-present ID) but
    // introduces a brand-new revoked content digest when revoked_content_digests is at cap
    // fails closed with `revoked_content_digests` without mutating channels.
    let mut new_digest_art = sample_artifact("rev-0000", "openssl", "1.0.2", 1_000)?;
    new_digest_art.revoked = true;
    new_digest_art.content_digest = Sha256Digest::from_bytes([0xFC; 32]);
    let mut digest_overflow_snap = build_snapshot(vec![new_digest_art])?;
    digest_overflow_snap.catalog_sequence = 2;
    digest_overflow_snap.created_at_secs = 2_000;
    digest_overflow_snap.expires_at_secs = 200_000;
    digest_overflow_snap.catalog_digest = compute_catalog_snapshot_digest(&digest_overflow_snap)?;
    let verified_digest_overflow = verify_snapshot(digest_overflow_snap)?;
    let before_dig_promote = channels.clone();
    assert_eq!(
        promote_channel_pointer(
            &mut channels,
            "parent",
            &verified_digest_overflow,
            10_000,
            &[],
        ),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests"
        })
    );
    assert_eq!(channels, before_dig_promote);
    Ok(())
}

#[test]
fn padded_catalog_ids_rejected_before_promotion_and_clean_tombstones_restore()
-> Result<(), PatchError> {
    let t = tenant();
    let mut padded_tomb = sample_artifact(" pkg-padded", "openssl", "1.0.0", 1_000)?;
    padded_tomb.revoked = true;
    let mut padded_snap = build_snapshot(vec![padded_tomb])?;
    padded_snap.catalog_digest = compute_catalog_snapshot_digest(&padded_snap)?;
    assert_eq!(
        padded_snap.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );
    assert_eq!(
        verify_snapshot(padded_snap),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut padded_dep = sample_artifact("pkg-main", "openssl", "1.0.0", 1_000)?;
    padded_dep.dependencies.push(String::from("dep-1 "));
    let padded_dep_snap = build_snapshot(vec![padded_dep])?;
    assert_eq!(
        padded_dep_snap.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut padded_sup = sample_artifact("pkg-main", "openssl", "1.0.0", 1_000)?;
    padded_sup.supersedes.push(String::from(" old-1"));
    let padded_sup_snap = build_snapshot(vec![padded_sup])?;
    assert_eq!(
        padded_sup_snap.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut padded_sid_snap =
        build_snapshot(vec![sample_artifact("pkg-ok", "openssl", "1.0.0", 1_000)?])?;
    padded_sid_snap.snapshot_id = String::from(" snap-1");
    assert_eq!(
        padded_sid_snap.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "snapshot_id",
        })
    );

    let mut clean_tomb = sample_artifact("pkg-clean-tomb", "openssl", "1.0.0", 1_000)?;
    clean_tomb.revoked = true;
    let mut clean_snap = build_snapshot(vec![clean_tomb])?;
    clean_snap.catalog_sequence = 1;
    clean_snap.created_at_secs = 2_000;
    clean_snap.expires_at_secs = 200_000;
    clean_snap.catalog_digest = compute_catalog_snapshot_digest(&clean_snap)?;
    let verified_clean = verify_snapshot(clean_snap)?;
    let parent = ReleaseChannel::new("canary", t.clone(), 0)?;
    let child = ReleaseChannel::new_child("prod", &parent, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), parent),
        (String::from("prod"), child),
    ]);
    let affected = promote_channel_pointer(&mut channels, "canary", &verified_clean, 10_000, &[])?;
    assert_eq!(affected, vec![String::from("canary"), String::from("prod")]);
    let restored_parent = ReleaseChannel::restore(channels["canary"].snapshot_state(), &t)?;
    let restored_child = ReleaseChannel::restore(channels["prod"].snapshot_state(), &t)?;
    assert!(
        restored_parent
            .revoked_artifacts()
            .contains("pkg-clean-tomb")
    );
    assert!(
        restored_child
            .revoked_artifacts()
            .contains("pkg-clean-tomb")
    );

    let mut padded_pinned = channels["canary"].snapshot_state();
    padded_pinned.pinned_snapshot_id = String::from(" snap-padded");
    assert_eq!(
        ReleaseChannel::restore(padded_pinned, &t),
        Err(PatchError::InvalidField {
            field: "pinned_catalog_sequence",
        })
    );
    Ok(())
}

#[test]
fn waivers_for_same_artifact_across_channels_and_snapshots_match_target_scope()
-> Result<(), PatchError> {
    let t = tenant();
    let other_tenant = TenantId::from_bytes([0xCC; 16]);
    let now = 20_000;
    let young_art = sample_artifact("pkg-shared-waiver", "openssl", "3.5.0", now - 300)?;
    let mut snap_a = build_snapshot(vec![young_art.clone()])?;
    snap_a.snapshot_id = String::from("snap-waiver-a");
    snap_a.catalog_sequence = 1;
    snap_a.created_at_secs = now - 500;
    snap_a.expires_at_secs = now + 86_400;
    snap_a.catalog_digest = compute_catalog_snapshot_digest(&snap_a)?;
    let verified_snap_a = verify_snapshot(snap_a.clone())?;

    let mut snap_b = snap_a.clone();
    snap_b.snapshot_id = String::from("snap-waiver-b");
    snap_b.catalog_sequence = 2;
    snap_b.catalog_digest = compute_catalog_snapshot_digest(&snap_b)?;

    let waiver_prod_a = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap_a.snapshot_id.clone(),
        catalog_digest: snap_a.catalog_digest,
        artifact_id: String::from("pkg-shared-waiver"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("prod emergency"),
        issued_at_secs: now - 100,
        expires_at_secs: now + 3_600,
    })?;
    let waiver_canary_a = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("canary"),
        snapshot_id: snap_a.snapshot_id.clone(),
        catalog_digest: snap_a.catalog_digest,
        artifact_id: String::from("pkg-shared-waiver"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("canary emergency"),
        issued_at_secs: now - 100,
        expires_at_secs: now + 3_600,
    })?;
    let waiver_prod_b = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap_b.snapshot_id.clone(),
        catalog_digest: snap_b.catalog_digest,
        artifact_id: String::from("pkg-shared-waiver"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("next snapshot emergency"),
        issued_at_secs: now - 100,
        expires_at_secs: now + 3_600,
    })?;
    let waiver_wrong_digest = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap_a.snapshot_id.clone(),
        catalog_digest: Sha256Digest::from_bytes([0xFE; 32]),
        artifact_id: String::from("pkg-shared-waiver"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("alternate digest"),
        issued_at_secs: now - 100,
        expires_at_secs: now + 3_600,
    })?;
    // Build a verified waiver for another tenant to ensure cross-tenant filtering works too.
    let other_approver_a = principal("sec-lead-a")?;
    let other_approver_b = principal("sec-lead-b")?;
    let other_waiver_data = EmergencyAgeWaiver {
        tenant_id: other_tenant.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap_a.snapshot_id,
        catalog_digest: snap_a.catalog_digest,
        artifact_id: String::from("pkg-shared-waiver"),
        content_digest: young_art.content_digest,
        approver_a: other_approver_a.clone(),
        approver_b: other_approver_b.clone(),
        justification: String::from("other tenant"),
        issued_at_secs: now - 100,
        expires_at_secs: now + 3_600,
    };
    let other_payload = encode_emergency_waiver_payload(&other_waiver_data)?;
    let keys_a = signer_keys("ot-waiver-a", 0x51);
    let keys_b = signer_keys("ot-waiver-b", 0x61);
    let env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        other_payload.clone(),
        &keys_a,
    )?;
    let env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        other_payload,
        &keys_b,
    )?;
    let verifier = DeterministicPatchVerifier;
    let other_signers = [
        AuthorizedSigner {
            tenant_id: &other_tenant,
            principal_id: &other_approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &other_tenant,
            principal_id: &other_approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_b,
        },
    ];
    let waiver_other_tenant = VerifiedEmergencyAgeWaiver::verify(
        other_waiver_data,
        &env_a,
        &env_b,
        &other_signers,
        &test_crypto_context(&verifier),
    )?;

    let mixed_waivers = [
        waiver_other_tenant,
        waiver_canary_a,
        waiver_prod_b,
        waiver_wrong_digest,
        waiver_prod_a,
    ];
    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 3_600)?,
    )]);
    promote_channel_pointer(&mut channels, "prod", &verified_snap_a, now, &mixed_waivers)?;
    let ep = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let report = evaluate_patch_eligibility(
        &verified_snap_a,
        &channels,
        "prod",
        &ep,
        "pkg-shared-waiver",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &mixed_waivers,
            now_secs: now,
        },
    )?;
    assert_eq!(report.installability, InstallabilityStatus::Installable);
    Ok(())
}

#[test]
fn emergency_revocation_quarantine_capacity_warnings_and_revocation_epoch_rotation()
-> Result<(), PatchError> {
    let t = tenant();
    let now = 20_000;
    let full_artifacts: BTreeSet<String> = (0..MAX_CHANNEL_REVOKED_ARTIFACTS)
        .map(|idx| format!("rev-art-{idx:04}"))
        .collect();
    let full_digests: BTreeSet<Sha256Digest> = (0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
        .map(|idx| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            Sha256Digest::from_bytes(bytes)
        })
        .collect();

    let make_snap = |id: &str,
                     seq: u64,
                     arts: Vec<ArtifactEntry>|
     -> Result<(CatalogSnapshot, VerifiedCatalogSnapshot), PatchError> {
        let mut snap = build_snapshot(arts)?;
        snap.snapshot_id = id.to_owned();
        snap.catalog_sequence = seq;
        snap.created_at_secs = 2_000;
        snap.expires_at_secs = 200_000;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        let verified = verify_snapshot(snap.clone())?;
        Ok((snap, verified))
    };

    // 1. Capacity warnings trigger deterministically at >= 85% saturation.
    let mut canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let warn_threshold =
        (MAX_CHANNEL_REVOKED_ARTIFACTS * REVOCATION_CAPACITY_WARNING_PERCENT).div_ceil(100);
    for idx in 0..(warn_threshold - 1) {
        canary.revoked_artifacts.insert(format!("warn-{idx:04}"));
    }
    assert!(!canary.revocation_capacity_status().approaching_capacity());
    canary
        .revoked_artifacts
        .insert(format!("warn-{warn_threshold:04}"));
    assert!(canary.revocation_capacity_status().approaching_capacity());

    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);
    let art_ok = sample_artifact("pkg-clean", "openssl", "3.4.0", 1_000)?;
    let (snap1_raw, snap1) = make_snap("snap-clean-1", 1, vec![art_ok.clone()])?;
    promote_channel_pointer(&mut channels, "canary", &snap1, now, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap1, now, &[])?;

    if let Some(prod_mut) = channels.get_mut("prod") {
        // Keep inherited `canary` revocations so parent-child revocation invariants hold,
        // and saturate the remaining primary slots up to MAX_CHANNEL_REVOKED_ARTIFACTS.
        for artifact_id in full_artifacts {
            if prod_mut.revoked_artifacts.len() >= MAX_CHANNEL_REVOKED_ARTIFACTS {
                break;
            }
            prod_mut.revoked_artifacts.insert(artifact_id);
        }
        prod_mut.revoked_content_digests = full_digests;
    }
    let warnings = check_revocation_capacity_warnings(&channels)?;
    assert_eq!(warnings.len(), 2);
    assert!(
        warnings
            .iter()
            .all(RevocationCapacityStatus::approaching_capacity)
    );

    // 2. Emergency artifact and digest revocations succeed on unsaturated parent and
    //    quarantine saturated descendant instead of refusing the revocation.
    let emergency_art =
        emergency_cascade_artifact_revocation(&mut channels, "canary", "pkg-emergency-zero-day")?;
    assert_eq!(emergency_art.revoked_channels, vec![String::from("canary")]);
    assert_eq!(
        emergency_art.quarantined_channels,
        vec![String::from("prod")]
    );
    assert!(channels["prod"].is_revocation_quarantined());

    let emergency_digest = Sha256Digest::from_bytes([0xE9; 32]);
    let emergency_dig =
        emergency_cascade_content_digest_revocation(&mut channels, "canary", emergency_digest)?;
    assert_eq!(emergency_dig.revoked_channels, vec![String::from("canary")]);
    assert_eq!(
        emergency_dig.quarantined_channels,
        vec![String::from("prod")]
    );

    // Quarantined channel blocks promotion, eligibility, SLA, and offline bundle import.
    let art_v2 = sample_artifact("pkg-clean-v2", "openssl", "3.4.1", 1_000)?;
    let (snap2_raw, snap2) = make_snap("snap-clean-2", 2, vec![art_v2.clone()])?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "prod", &snap2, now, &[]),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("prod"),
        })
    );
    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    assert_eq!(
        evaluate_patch_eligibility(
            &snap1,
            &channels,
            "prod",
            &ep,
            "pkg-clean",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: now,
            },
        ),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("prod"),
        })
    );
    let sla_policy = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 2 * 86_400,
    };
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &ep,
            &snap1,
            &channels,
            "prod",
            "pkg-clean",
            &PatchSlaEvaluationContext {
                sla_policy: &sla_policy,
                active_decision: None,
                now_secs: now,
            },
        ),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("prod"),
        })
    );
    let bundle_signer = principal("quarantine-bundler")?;
    let bundle_keys = signer_keys("q-bundle", 0x71);
    let cat_keys = signer_keys("catalog", 0x11);
    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let snap2_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap2_raw)?,
        &cat_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap2_raw.snapshot_id,
            snap2_raw.catalog_sequence,
            snap2_raw.expires_at_secs,
            &snap2_raw.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let q_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap2_raw.catalog_sequence,
        expires_at_secs: snap2_raw.expires_at_secs,
        declared_catalog_digest: snap2_raw.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap2_env,
        snapshot: snap2_raw.clone(),
    };
    let auth_b = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_c = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap2_raw.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "prod",
            q_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_b,
                authorized_catalog_signers: &auth_c,
                crypto: &ctx,
                now_secs: now,
                waivers: &[],
            },
        ),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("prod"),
        })
    );
    let _ = snap1_raw;

    // 3. Rotation rejects reintroducing any previously revoked artifact or content digest,
    //    refuses to drop any own or pending revocation, and succeeds only when every own and
    //    pending revocation is preserved within capacity bounds while advancing revocation_epoch.
    let mut reintroduced = sample_artifact("pkg-reintro", "openssl", "3.4.2", 1_000)?;
    reintroduced.content_digest = emergency_digest;
    let (_, snap_reintro) = make_snap("snap-reintro", 2, vec![reintroduced])?;
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "prod",
            &snap_reintro,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-reintro"),
        })
    );

    // Saturated `prod` holds MAX_CHANNEL_REVOKED_ARTIFACTS own revocations plus the pending
    // quarantine revocation (`pkg-emergency-zero-day`), so rotating with empty retained sets
    // fails closed instead of silently discarding prior revocations or clearing quarantine.
    assert!(
        channels["prod"]
            .pending_quarantined_artifacts()
            .contains("pkg-emergency-zero-day")
    );
    assert!(
        channels["prod"]
            .pending_quarantined_digests()
            .contains(&emergency_digest)
    );
    assert!(matches!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "prod",
            &snap2,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked { .. })
    ));
    assert!(channels["prod"].is_revocation_quarantined());

    // Rotating `canary` (below capacity) succeeds when every own revocation is preserved.
    let canary_retained_arts = channels["canary"].revoked_artifacts().clone();
    let retained_digs = BTreeSet::from([emergency_digest]);
    let rotated_canary = rotate_channel_revocation_epoch(
        &mut channels,
        "canary",
        &snap2,
        now,
        &[],
        &canary_retained_arts,
        &retained_digs,
    )?;
    assert_eq!(
        rotated_canary,
        vec![String::from("canary"), String::from("prod")]
    );
    assert_eq!(channels["canary"].revocation_epoch(), 1);
    assert_eq!(
        channels["canary"].revoked_artifacts().len(),
        canary_retained_arts.len()
    );
    assert_eq!(channels["canary"].revoked_content_digests().len(), 1);
    // Descendant pinned on older snapshot inherits floor/epoch=1 and stays quarantined because
    // its combined own + pending revocations exceed capacity.
    assert_eq!(channels["prod"].revocation_epoch(), 1);
    assert!(channels["prod"].is_revocation_quarantined());

    // A quarantined channel whose combined own + pending revocations fit within capacity fails
    // closed when a pending revocation is omitted, and clears quarantine + pending sets once
    // every own and pending revocation is retained.
    let q_state = ReleaseChannelState {
        channel_id: String::from("quar-recoverable"),
        tenant_id: t.clone(),
        pinned_snapshot_id: snap1.snapshot().snapshot_id.clone(),
        pinned_catalog_digest: Some(snap1.snapshot().catalog_digest),
        pinned_catalog_sequence: 1,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::from([String::from("pkg-own-rev")]),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::from([String::from("pkg-emergency-zero-day")]),
        pending_quarantined_digests: BTreeSet::from([emergency_digest]),
        revocation_epoch: 1,
        revocation_quarantined: true,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut q_map = BTreeMap::from([(
        String::from("quar-recoverable"),
        ReleaseChannel::restore(q_state, &t)?,
    )]);
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut q_map,
            "quar-recoverable",
            &snap2,
            now,
            &[],
            &BTreeSet::from([String::from("pkg-own-rev")]),
            &retained_digs,
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-emergency-zero-day"),
        })
    );
    assert!(q_map["quar-recoverable"].is_revocation_quarantined());

    let retained_arts = BTreeSet::from([
        String::from("pkg-own-rev"),
        String::from("pkg-emergency-zero-day"),
    ]);
    let rotated_q = rotate_channel_revocation_epoch(
        &mut q_map,
        "quar-recoverable",
        &snap2,
        now,
        &[],
        &retained_arts,
        &retained_digs,
    )?;
    assert_eq!(rotated_q, vec![String::from("quar-recoverable")]);
    assert!(!q_map["quar-recoverable"].is_revocation_quarantined());
    assert!(
        q_map["quar-recoverable"]
            .pending_quarantined_artifacts()
            .is_empty()
    );
    assert!(
        q_map["quar-recoverable"]
            .pending_quarantined_digests()
            .is_empty()
    );
    assert_eq!(q_map["quar-recoverable"].revocation_epoch(), 2);
    assert_eq!(q_map["quar-recoverable"].revoked_artifacts().len(), 2);
    assert_eq!(q_map["quar-recoverable"].revoked_content_digests().len(), 1);

    // Anchored restore rejects rolling back revocation_epoch below the anchor minimum.
    let mut rolled_epoch_state = q_map["quar-recoverable"].snapshot_state();
    rolled_epoch_state.revocation_epoch = 1;
    let epoch_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 2,
        min_sequence_floor_digest: Some(snap2.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 2,
        required_revoked_artifacts: retained_arts,
        required_revoked_content_digests: retained_digs,
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert!(matches!(
        ReleaseChannel::restore_anchored(rolled_epoch_state, &t, &epoch_anchor),
        Err(PatchError::ChannelHierarchyInvalid { .. })
    ));
    assert!(
        ReleaseChannel::restore_anchored(
            q_map["quar-recoverable"].snapshot_state(),
            &t,
            &epoch_anchor,
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn offline_import_binds_target_channel_and_filters_foreign_rules_and_inactive_waivers()
-> Result<(), PatchError> {
    let t = tenant();
    let other_tenant = TenantId::from_bytes([0xDD; 16]);
    let now = 20_000;
    let young_art = sample_artifact("pkg-bound", "openssl", "3.5.1", now - 300)?;
    let mut snap = build_snapshot(vec![young_art.clone()])?;
    snap.snapshot_id = String::from("snap-bound-1");
    snap.catalog_sequence = 1;
    snap.created_at_secs = now - 500;
    snap.expires_at_secs = now + 86_400;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;

    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let cat_keys = signer_keys("catalog", 0x11);
    let bundle_keys = signer_keys("bound-bundle", 0x81);
    let bundle_signer = principal("bound-bundler")?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &cat_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap.snapshot_id,
            snap.catalog_sequence,
            snap.expires_at_secs,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env,
        snapshot: snap.clone(),
    };
    let auth_b = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_c = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];

    // Include an expired waiver AND a not-yet-active waiver alongside a valid active renewal
    // for the exact same (tenant, channel, snapshot, digest, artifact) scope.
    let expired_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-bound"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("earlier expired window"),
        issued_at_secs: now - 400,
        expires_at_secs: now - 10,
    })?;
    let future_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-bound"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("scheduled later window"),
        issued_at_secs: now + 600,
        expires_at_secs: now + 7_200,
    })?;
    let active_renewal = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-bound"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("active emergency renewal"),
        issued_at_secs: now - 5,
        expires_at_secs: now + 3_600,
    })?;
    let waivers = [expired_waiver, future_waiver, active_renewal];

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 3_600)?,
    )]);
    let imported = import_offline_catalog_bundle(
        &t,
        &channels,
        "prod",
        bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_b,
            authorized_catalog_signers: &auth_c,
            crypto: &ctx,
            now_secs: now,
            waivers: &waivers,
        },
    )?;
    assert_eq!(imported.target_channel_id(), "prod");
    assert_eq!(imported.snapshot_id(), "snap-bound-1");
    assert_eq!(imported.catalog_sequence(), 1);
    assert_eq!(imported.catalog_digest(), snap.catalog_digest);
    assert_eq!(imported.raw_snapshot().snapshot_id, imported.snapshot_id());
    assert_eq!(
        imported.bundle_policy_decision(),
        imported.snapshot_policy_decision()
    );

    let updated = promote_imported_offline_catalog(&mut channels, &imported, now, &waivers)?;
    assert_eq!(updated, vec![String::from("prod")]);

    // Malformed foreign-tenant version-control rule is ignored and cannot DoS tenant evaluation.
    let malformed_foreign_rule = VersionControlRule {
        rule_id: String::from("  "),
        tenant_id: other_tenant,
        artifact_name: String::from(""),
        kind: VersionControlKind::Exclusion,
        owner: principal("foreign-admin")?,
        reason: String::new(),
        expires_at_secs: 0,
    };
    let ep = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let report = evaluate_imported_offline_catalog_eligibility(
        &imported,
        &channels,
        &ep,
        "pkg-bound",
        &PatchEligibilityContext {
            rules: std::slice::from_ref(&malformed_foreign_rule),
            decisions: &[],
            waivers: &waivers,
            now_secs: now,
        },
    )?;
    assert_eq!(report.installability, InstallabilityStatus::Installable);

    // Canonical os_family and bounded trimmed channel/waiver/decision identifiers enforced.
    let mut bad_os_ep = ep;
    bad_os_ep.os_family = String::from("Linux-Debian");
    assert_eq!(
        evaluate_imported_offline_catalog_eligibility(
            &imported,
            &channels,
            &bad_os_ep,
            "pkg-bound",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &waivers,
                now_secs: now,
            },
        ),
        Err(PatchError::InvalidField { field: "os_family" })
    );

    let mut bad_os_art = sample_artifact("pkg-bad-os", "openssl", "1.0.0", 1_000)?;
    bad_os_art.applicable_os_families = BTreeSet::from([String::from("linux debian")]);
    let bad_os_snap = build_snapshot(vec![bad_os_art])?;
    assert_eq!(
        bad_os_snap.validate_basic_bounds(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    assert_eq!(
        ReleaseChannel::new(" prod", tenant(), 0),
        Err(PatchError::InvalidField {
            field: "channel_id",
        })
    );
    let oversized_id = "c".repeat(MAX_CATALOG_ID_BYTES + 1);
    assert_eq!(
        ReleaseChannel::new(&oversized_id, tenant(), 0),
        Err(PatchError::InvalidField {
            field: "channel_id",
        })
    );
    let padded_waiver = EmergencyAgeWaiver {
        tenant_id: tenant(),
        channel_id: String::from(" prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: String::from("pkg-bound"),
        content_digest: young_art.content_digest,
        approver_a: principal("sec-lead-a")?,
        approver_b: principal("sec-lead-b")?,
        justification: String::from("padded channel"),
        issued_at_secs: now - 5,
        expires_at_secs: now + 3_600,
    };
    assert!(matches!(
        verify_waiver(padded_waiver),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    let padded_dnp = DecisionNotToPatch {
        decision_id: String::from(" dnp-padded"),
        tenant_id: tenant(),
        artifact_id: String::from("pkg-bound"),
        content_digest: young_art.content_digest,
        target_scope: String::from("site:a"),
        owner: principal("sec-owner")?,
        justification: String::from("padded decision id"),
        compensating_controls: String::from("waf"),
        issued_at_secs: now - 5,
        expires_at_secs: now + 3_600,
    };
    let dnp_keys = signer_keys("dnp-pad", 0x82);
    assert!(matches!(
        encode_decision_not_to_patch_payload(&padded_dnp),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    let dnp_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        b"{}".to_vec(),
        &dnp_keys,
    )?;
    let t_now = tenant();
    let dnp_owner = padded_dnp.owner.clone();
    let dnp_auth = [AuthorizedSigner {
        tenant_id: &t_now,
        principal_id: &dnp_owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &dnp_keys,
    }];
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify(padded_dnp, &dnp_env, &dnp_auth, &ctx),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    Ok(())
}

#[test]
fn revocation_warning_flags_rotation_boundaries_waiver_start_and_offline_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let now = 20_000_000i64;
    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let cat_keys = signer_keys("cat-rot-edge", 0x91);
    let bundle_keys = signer_keys("bun-rot-edge", 0x92);
    let w_keys_a = signer_keys("wa-edge", 0x93);
    let w_keys_b = signer_keys("wb-edge", 0xA3);
    let bundle_signer = principal("edge-bundler")?;

    let make_verified_snap =
        |id: &str,
         seq: u64,
         artifacts: Vec<ArtifactEntry>|
         -> Result<(CatalogSnapshot, VerifiedCatalogSnapshot), Box<dyn std::error::Error>> {
            let mut snap = CatalogSnapshot {
                tenant_id: t.clone(),
                snapshot_id: String::from(id),
                catalog_sequence: seq,
                created_at_secs: now - 10,
                expires_at_secs: now + 86_400,
                metadata_source: String::from("vendor-feed"),
                signer_id: principal("catalog-signer")?,
                artifacts: artifacts
                    .into_iter()
                    .map(|a| (a.artifact_id.clone(), a))
                    .collect(),
                catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
            };
            snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
            let env = sign_envelope(
                SignatureDomain::PatchCatalogSnapshot,
                encode_catalog_snapshot_payload(&snap)?,
                &cat_keys,
            )?;
            let signer_id = snap.signer_id.clone();
            let auth = [AuthorizedSigner {
                tenant_id: &t,
                principal_id: &signer_id,
                purpose: SignerPurpose::CatalogSnapshot,
                trusted_keys: &cat_keys,
            }];
            let verified = VerifiedCatalogSnapshot::verify(snap.clone(), &env, &auth, &ctx)?;
            Ok((snap, verified))
        };

    // 1. RevocationCapacityStatus::approaching_capacity() and check_revocation_capacity_warnings
    //    trigger on each flag independently (artifact-only, digest-only, quarantine-only).
    let base_status = RevocationCapacityStatus {
        channel_id: String::from("ch"),
        artifact_count: 0,
        artifact_limit: MAX_CHANNEL_REVOKED_ARTIFACTS,
        digest_count: 0,
        digest_limit: MAX_CHANNEL_REVOKED_CONTENT_DIGESTS,
        artifact_warning: false,
        digest_warning: false,
        quarantined: false,
    };
    assert!(!base_status.approaching_capacity());
    assert!(
        RevocationCapacityStatus {
            artifact_warning: true,
            ..base_status.clone()
        }
        .approaching_capacity()
    );
    assert!(
        RevocationCapacityStatus {
            digest_warning: true,
            ..base_status.clone()
        }
        .approaching_capacity()
    );
    assert!(
        RevocationCapacityStatus {
            quarantined: true,
            ..base_status
        }
        .approaching_capacity()
    );

    let warn_digest_threshold =
        (MAX_CHANNEL_REVOKED_CONTENT_DIGESTS * REVOCATION_CAPACITY_WARNING_PERCENT).div_ceil(100);
    let warn_digests: BTreeSet<Sha256Digest> = (0..warn_digest_threshold)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(u32::try_from(i).unwrap_or(0)).to_be_bytes());
            Sha256Digest::from_bytes(b)
        })
        .collect();
    let dig_only_ch = ReleaseChannel::restore(
        ReleaseChannelState {
            channel_id: String::from("dig-warn"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: None,
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: warn_digests,
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: false,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
        &t,
    )?;
    let quar_only_ch = ReleaseChannel::restore(
        ReleaseChannelState {
            channel_id: String::from("quar-only"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: None,
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: true,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
        &t,
    )?;
    let clean_ch = ReleaseChannel::new("clean", t.clone(), 0)?;
    let warn_map = BTreeMap::from([
        (String::from("clean"), clean_ch),
        (String::from("dig-warn"), dig_only_ch),
        (String::from("quar-only"), quar_only_ch),
    ]);
    let warned = check_revocation_capacity_warnings(&warn_map)?;
    let warned_ids: Vec<&str> = warned.iter().map(|s| s.channel_id.as_str()).collect();
    assert_eq!(warned_ids, vec!["dig-warn", "quar-only"]);

    // 2. index_verified_waivers accepts exact inclusive start boundary (now == issued_at_secs)
    //    and ImportedOfflineCatalog::catalog_sequence returns non-1 sequence accurately.
    let young_art = sample_artifact("pkg-waiver-start", "curl", "8.10.0", now - 60)?;
    let (snap_seq2_raw, snap_seq2) = make_verified_snap("snap-seq-2", 2, vec![young_art.clone()])?;
    let exact_waiver = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("offline-ch"),
        snapshot_id: snap_seq2_raw.snapshot_id.clone(),
        catalog_digest: snap_seq2_raw.catalog_digest,
        artifact_id: String::from("pkg-waiver-start"),
        content_digest: young_art.content_digest,
        approver_a: principal("wa-start-a")?,
        approver_b: principal("wa-start-b")?,
        justification: String::from("boundary waiver"),
        issued_at_secs: now,
        expires_at_secs: now + 3_600,
    };
    let w_payload = encode_emergency_waiver_payload(&exact_waiver)?;
    let w_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload.clone(),
        &w_keys_a,
    )?;
    let w_env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload,
        &w_keys_b,
    )?;
    let approver_a = exact_waiver.approver_a.clone();
    let approver_b = exact_waiver.approver_b.clone();
    let auth_w = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_a,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_b,
        },
    ];
    let verified_waiver =
        VerifiedEmergencyAgeWaiver::verify(exact_waiver, &w_env_a, &w_env_b, &auth_w, &ctx)?;
    let offline_ch = ReleaseChannel::new("offline-ch", t.clone(), 86_400)?;
    let mut offline_map = BTreeMap::from([(String::from("offline-ch"), offline_ch)]);
    let snap2_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap_seq2_raw)?,
        &cat_keys,
    )?;
    let bun2_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "offline-ch",
            &snap_seq2_raw.snapshot_id,
            snap_seq2_raw.catalog_sequence,
            snap_seq2_raw.expires_at_secs,
            &snap_seq2_raw.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let auth_b = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let snap2_signer = snap_seq2_raw.signer_id.clone();
    let auth_c = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap2_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let imported2 = import_offline_catalog_bundle(
        &t,
        &offline_map,
        "offline-ch",
        OfflineCatalogBundle {
            target_channel_id: String::from("offline-ch"),
            catalog_sequence: 2,
            expires_at_secs: snap_seq2_raw.expires_at_secs,
            declared_catalog_digest: snap_seq2_raw.catalog_digest,
            bundle_signer_id: bundle_signer.clone(),
            bundle_envelope: bun2_env,
            snapshot_envelope: snap2_env,
            snapshot: snap_seq2_raw,
        },
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_b,
            authorized_catalog_signers: &auth_c,
            crypto: &ctx,
            now_secs: now,
            waivers: std::slice::from_ref(&verified_waiver),
        },
    )?;
    assert_eq!(imported2.catalog_sequence(), 2);
    promote_channel_pointer(
        &mut offline_map,
        "offline-ch",
        &snap_seq2,
        now,
        std::slice::from_ref(&verified_waiver),
    )?;

    // 3. rotate_channel_revocation_epoch boundaries:
    //    (a) unpromoted root with inherited_sequence_floor rejects <= floor and accepts > floor;
    //    (b) child channel rejects < ancestor_sequence_floor and accepts == ancestor_sequence_floor;
    //    (c) revoked artifact published_at_secs: > now rejected, == now accepted, < now accepted;
    //    (d) compacted artifact/digest bounds: == MAX accepted, > MAX rejected;
    //    (e) unpromoted descendant (pinned == 0) AND promoted descendant (>= promoted_floor)
    //        preserve their own revocation entries and transition to quarantine fail-closed
    //        if unioning ancestor compacted sets exceeds capacity bounds.
    let (_, snap_s4) = make_verified_snap(
        "snap-s4",
        4,
        vec![sample_artifact("pkg-s4", "zlib", "1.3.1", now - 10_000)?],
    )?;
    let (_, snap_s5) = make_verified_snap(
        "snap-s5",
        5,
        vec![sample_artifact("pkg-s5", "zlib", "1.3.2", now - 10_000)?],
    )?;
    let (_, snap_s6) = make_verified_snap(
        "snap-s6",
        6,
        vec![sample_artifact("pkg-s6", "zlib", "1.3.3", now - 10_000)?],
    )?;
    let root_unpromoted = ReleaseChannel::restore(
        ReleaseChannelState {
            channel_id: String::from("root-unprom"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 5,
            inherited_sequence_floor_digest: Some(snap_s5.snapshot().catalog_digest),
            min_release_age_secs: 0,
            parent_channel_id: None,
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 1,
            revocation_quarantined: true,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
        &t,
    )?;
    let mut root_map = BTreeMap::from([(String::from("root-unprom"), root_unpromoted)]);
    assert!(matches!(
        rotate_channel_revocation_epoch(
            &mut root_map,
            "root-unprom",
            &snap_s5,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::CatalogSequenceRollback { .. })
    ));
    let _ = rotate_channel_revocation_epoch(
        &mut root_map,
        "root-unprom",
        &snap_s6,
        now,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;
    assert_eq!(root_map["root-unprom"].pinned_catalog_sequence(), 6);

    // Child channel below vs at ancestor_sequence_floor, plus unpromoted & promoted descendants.
    let parent_ch = ReleaseChannel::new("parent", t.clone(), 0)?;
    let child_ch = ReleaseChannel::new_child("child", &parent_ch, 0)?;
    let unprom_desc = ReleaseChannel::new_child("desc-unprom", &child_ch, 0)?;
    let prom_desc = ReleaseChannel::new_child("desc-prom", &child_ch, 0)?;
    let mut tree = BTreeMap::from([
        (String::from("parent"), parent_ch),
        (String::from("child"), child_ch),
        (String::from("desc-unprom"), unprom_desc),
        (String::from("desc-prom"), prom_desc),
    ]);
    promote_channel_pointer(&mut tree, "parent", &snap_s5, now, &[])?;
    promote_channel_pointer(&mut tree, "desc-prom", &snap_s6, now, &[])?;
    // Seed one descendant-local revocation on each descendant so union with exact_max_arts
    // exceeds capacity and forces both descendants into fail-closed quarantine without
    // dropping their own revocation entries.
    let _ = emergency_cascade_artifact_revocation(&mut tree, "desc-unprom", "stale-unprom-art")?;
    let _ = emergency_cascade_artifact_revocation(&mut tree, "desc-prom", "stale-prom-art")?;

    // Child rotation below ancestor_sequence_floor (4 < 5) fails closed.
    assert!(matches!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_s4,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::CatalogSequenceRollback { .. })
    ));

    // Revoked artifact future timestamp (> now) fails closed; == now succeeds.
    let mut rev_future = sample_artifact("pkg-rev-fut", "foo", "1.0.0", now + 1)?;
    rev_future.revoked = true;
    let (_, snap_rev_fut) = make_verified_snap("snap-rev-fut", 7, vec![rev_future])?;
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_rev_fut,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::FuturePublicationTimestamp {
            artifact_id: String::from("pkg-rev-fut"),
        })
    );

    let mut rev_now = sample_artifact("pkg-rev-now", "foo", "1.0.1", now)?;
    rev_now.revoked = true;
    let mut rev_past = sample_artifact("pkg-rev-past", "foo", "1.0.2", now - 1)?;
    rev_past.revoked = true;
    let clean_art = sample_artifact("pkg-clean-s7", "bar", "1.0.0", now - 10_000)?;
    let (_, snap_rev_ok) =
        make_verified_snap("snap-rev-ok", 7, vec![rev_now, rev_past, clean_art])?;

    // Exceeding compacted_artifacts (> MAX_CHANNEL_REVOKED_ARTIFACTS) fails closed.
    let exact_max_arts: BTreeSet<String> = (0..MAX_CHANNEL_REVOKED_ARTIFACTS)
        .map(|i| format!("ret-art-{i:04}"))
        .collect();
    let mut over_max_arts = exact_max_arts.clone();
    over_max_arts.insert(String::from("ret-art-overflow"));
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_s5,
            now,
            &[],
            &over_max_arts,
            &BTreeSet::new(),
        ),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        })
    );

    // Exceeding compacted_digests (> MAX_CHANNEL_REVOKED_CONTENT_DIGESTS) fails closed.
    let exact_max_digs: BTreeSet<Sha256Digest> = (0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(u32::try_from(i).unwrap_or(0)).to_be_bytes());
            b[31] = 0xAA;
            Sha256Digest::from_bytes(b)
        })
        .collect();
    let mut over_max_digs = exact_max_digs.clone();
    over_max_digs.insert(Sha256Digest::from_bytes([0xBB; 32]));
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_s5,
            now,
            &[],
            &BTreeSet::new(),
            &over_max_digs,
        ),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests",
        })
    );

    // Exact boundary (== MAX_CHANNEL_REVOKED_ARTIFACTS and == MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
    // on child at seq == ancestor_sequence_floor (5) succeeds; both descendants already hold
    // descendant-local revocations, so unioning exact_max_arts would exceed capacity -> both
    // preserve their existing revocation entries and transition to fail-closed quarantine.
    let _ = rotate_channel_revocation_epoch(
        &mut tree,
        "child",
        &snap_s5,
        now,
        &[],
        &exact_max_arts,
        &exact_max_digs,
    )?;
    assert_eq!(
        tree["child"].revoked_artifacts().len(),
        MAX_CHANNEL_REVOKED_ARTIFACTS
    );
    assert!(!tree["child"].is_revocation_quarantined());
    assert!(
        tree["desc-unprom"]
            .revoked_artifacts()
            .contains("stale-unprom-art")
    );
    assert!(
        tree["desc-prom"]
            .revoked_artifacts()
            .contains("stale-prom-art")
    );
    assert!(tree["desc-unprom"].is_revocation_quarantined());
    assert!(tree["desc-prom"].is_revocation_quarantined());

    // Rotating an already-pinned child at its exact current sequence (5 <= 5) fails closed
    // even though 5 >= ancestor_sequence_floor (5) and it is not an unpromoted root.
    assert!(matches!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_s5,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::CatalogSequenceRollback { .. })
    ));

    // Rotating again while omitting existing revocations fails closed (cannot silently drop
    // `exact_max_arts`), leaving `child` and descendants unchanged.
    assert!(matches!(
        rotate_channel_revocation_epoch(
            &mut tree,
            "child",
            &snap_rev_ok,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked { .. })
    ));

    // A fresh child channel under `parent` rotates cleanly onto `snap_rev_ok` (recording
    // tombstones published at `now` and `now - 1`).
    let child2_ch = ReleaseChannel::new_child("child2", &tree["parent"], 0)?;
    let desc2_unprom = ReleaseChannel::new_child("desc2-unprom", &child2_ch, 0)?;
    let desc2_prom = ReleaseChannel::new_child("desc2-prom", &child2_ch, 0)?;
    let mut tree2 = BTreeMap::from([
        (String::from("parent"), tree["parent"].clone()),
        (String::from("child2"), child2_ch),
        (String::from("desc2-unprom"), desc2_unprom),
        (String::from("desc2-prom"), desc2_prom),
    ]);
    promote_channel_pointer(&mut tree2, "desc2-prom", &snap_s6, now, &[])?;
    let _ = emergency_cascade_artifact_revocation(&mut tree2, "desc2-unprom", "stale-unprom-art")?;
    let _ = emergency_cascade_artifact_revocation(&mut tree2, "desc2-prom", "stale-prom-art")?;
    let _ = rotate_channel_revocation_epoch(
        &mut tree2,
        "child2",
        &snap_rev_ok,
        now,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;
    assert!(tree2["child2"].revoked_artifacts().contains("pkg-rev-now"));
    assert!(tree2["child2"].revoked_artifacts().contains("pkg-rev-past"));

    // Direct rotation of each descendant onto clean post-rotation snapshots rejects omitting
    // its own local revocation, and succeeds when preserving it.
    let (_, snap_s8) = make_verified_snap(
        "snap-s8",
        8,
        vec![sample_artifact("pkg-s8", "zlib", "1.3.4", now - 10_000)?],
    )?;
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut tree2,
            "desc2-unprom",
            &snap_s8,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("stale-unprom-art"),
        })
    );
    let _ = rotate_channel_revocation_epoch(
        &mut tree2,
        "desc2-unprom",
        &snap_s8,
        now,
        &[],
        &BTreeSet::from([String::from("stale-unprom-art")]),
        &BTreeSet::new(),
    )?;
    let _ = rotate_channel_revocation_epoch(
        &mut tree2,
        "desc2-prom",
        &snap_s8,
        now,
        &[],
        &BTreeSet::from([String::from("stale-prom-art")]),
        &BTreeSet::new(),
    )?;
    assert!(!tree2["desc2-unprom"].is_revocation_quarantined());
    assert!(!tree2["desc2-prom"].is_revocation_quarantined());
    assert!(
        tree2["desc2-unprom"]
            .revoked_artifacts()
            .contains("stale-unprom-art")
    );
    assert!(
        tree2["desc2-prom"]
            .revoked_artifacts()
            .contains("stale-prom-art")
    );
    assert!(
        tree2["desc2-unprom"]
            .revoked_artifacts()
            .contains("pkg-rev-now")
    );
    assert!(
        tree2["desc2-prom"]
            .revoked_artifacts()
            .contains("pkg-rev-now")
    );
    Ok(())
}

#[test]
fn ancestor_rotation_preserves_descendant_revocations_and_quarantine_across_all_states()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let now = 21_000_000i64;
    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let cat_keys = signer_keys("cat-desc-keep", 0x95);

    let make_verified_snap = |id: &str,
                              seq: u64,
                              artifacts: Vec<ArtifactEntry>|
     -> Result<VerifiedCatalogSnapshot, Box<dyn std::error::Error>> {
        let mut snap = CatalogSnapshot {
            tenant_id: t.clone(),
            snapshot_id: String::from(id),
            catalog_sequence: seq,
            created_at_secs: now - 10,
            expires_at_secs: now + 86_400,
            metadata_source: String::from("vendor-feed"),
            signer_id: principal("catalog-signer")?,
            artifacts: artifacts
                .into_iter()
                .map(|a| (a.artifact_id.clone(), a))
                .collect(),
            catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        };
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &cat_keys,
        )?;
        let signer_id = snap.signer_id.clone();
        let auth = [AuthorizedSigner {
            tenant_id: &t,
            principal_id: &signer_id,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &cat_keys,
        }];
        Ok(VerifiedCatalogSnapshot::verify(snap, &env, &auth, &ctx)?)
    };

    let art_keep_id = sample_artifact("pkg-desc-id-rev", "app-a", "1.0.0", now - 10_000)?;
    let art_keep_dig = sample_artifact("pkg-desc-dig-rev", "app-b", "1.0.0", now - 10_000)?;
    let art_clean = sample_artifact("pkg-clean-base", "app-c", "1.0.0", now - 10_000)?;
    let snap1 = make_verified_snap("snap-1", 1, vec![art_clean.clone()])?;
    let snap2 = make_verified_snap(
        "snap-2",
        2,
        vec![art_keep_id.clone(), art_keep_dig.clone(), art_clean.clone()],
    )?;
    let snap3 = make_verified_snap("snap-3", 3, vec![art_clean])?;

    let root = ReleaseChannel::new("root", t.clone(), 0)?;
    let desc_ahead = ReleaseChannel::new_child("desc-ahead", &root, 0)?;
    let desc_unprom = ReleaseChannel::new_child("desc-unprom", &root, 0)?;
    let desc_quar = ReleaseChannel::restore(
        ReleaseChannelState {
            channel_id: String::from("desc-quar"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: Some(String::from("root")),
            revoked_artifacts: BTreeSet::from([String::from("pkg-quar-local")]),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: true,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        },
        &t,
    )?;
    let mut channels = BTreeMap::from([
        (String::from("root"), root),
        (String::from("desc-ahead"), desc_ahead),
        (String::from("desc-unprom"), desc_unprom),
        (String::from("desc-quar"), desc_quar),
    ]);

    // Promote desc-ahead to seq 2 (which contains art_keep_id and art_keep_dig), then
    // revoke art_keep_id by artifact ID and art_keep_dig by content digest ONLY on desc-ahead
    // and desc-unprom.
    promote_channel_pointer(&mut channels, "desc-ahead", &snap2, now, &[])?;
    cascade_revocation(&mut channels, "desc-ahead", &art_keep_id.artifact_id)?;
    cascade_content_digest_revocation(&mut channels, "desc-ahead", art_keep_dig.content_digest)?;
    cascade_revocation(&mut channels, "desc-unprom", &art_keep_id.artifact_id)?;
    cascade_content_digest_revocation(&mut channels, "desc-unprom", art_keep_dig.content_digest)?;

    // Rotate ancestor `root` onto seq 1 (so desc-ahead pinned at 2 >= 1 and desc-unprom at 0).
    let _ = rotate_channel_revocation_epoch(
        &mut channels,
        "root",
        &snap1,
        now,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;

    // Neither desc-ahead nor desc-unprom may drop its local artifact-ID or digest revocations,
    // and desc-quar must keep its quarantine posture until explicitly rotated.
    assert!(
        channels["desc-ahead"]
            .revoked_artifacts()
            .contains(&art_keep_id.artifact_id)
    );
    assert!(
        channels["desc-ahead"]
            .revoked_content_digests()
            .contains(&art_keep_dig.content_digest)
    );
    assert!(
        channels["desc-unprom"]
            .revoked_artifacts()
            .contains(&art_keep_id.artifact_id)
    );
    assert!(
        channels["desc-unprom"]
            .revoked_content_digests()
            .contains(&art_keep_dig.content_digest)
    );
    assert!(channels["desc-quar"].is_revocation_quarantined());

    // Eligibility on desc-ahead MUST still block BOTH artifacts by revocation.
    let ep = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let eval_ctx = PatchEligibilityContext {
        rules: &[],
        decisions: &[],
        waivers: &[],
        now_secs: now,
    };
    let rep_id = evaluate_patch_eligibility(
        &snap2,
        &channels,
        "desc-ahead",
        &ep,
        &art_keep_id.artifact_id,
        &eval_ctx,
    )?;
    assert_eq!(
        rep_id.installability,
        InstallabilityStatus::BlockedByRevocation
    );
    let rep_dig = evaluate_patch_eligibility(
        &snap2,
        &channels,
        "desc-ahead",
        &ep,
        &art_keep_dig.artifact_id,
        &eval_ctx,
    )?;
    assert_eq!(
        rep_dig.installability,
        InstallabilityStatus::BlockedByRevocation
    );

    // Promoting desc-unprom onto snap2 must still reject the revoked artifacts!
    assert!(matches!(
        promote_channel_pointer(&mut channels, "desc-unprom", &snap2, now, &[]),
        Err(PatchError::ArtifactRevoked { .. })
    ));

    // Direct rotation of desc-ahead onto clean snap3 refuses to silently drop its own
    // artifact-ID or digest revocations, and succeeds once both are preserved.
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "desc-ahead",
            &snap3,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: art_keep_id.artifact_id.clone(),
        })
    );
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "desc-ahead",
            &snap3,
            now,
            &[],
            &BTreeSet::from([art_keep_id.artifact_id.clone()]),
            &BTreeSet::new(),
        ),
        Err(PatchError::RevokedContentDigestMissing {
            content_digest: art_keep_dig.content_digest,
        })
    );
    let _ = rotate_channel_revocation_epoch(
        &mut channels,
        "desc-ahead",
        &snap3,
        now,
        &[],
        &BTreeSet::from([art_keep_id.artifact_id.clone()]),
        &BTreeSet::from([art_keep_dig.content_digest]),
    )?;
    assert!(
        channels["desc-ahead"]
            .revoked_artifacts()
            .contains(&art_keep_id.artifact_id)
    );
    assert!(
        channels["desc-ahead"]
            .revoked_content_digests()
            .contains(&art_keep_dig.content_digest)
    );
    Ok(())
}

#[test]
fn narrative_text_and_identifier_bounds_enforced_at_n_and_n_plus_1()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let now = 22_000_000i64;
    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let w_keys_a = signer_keys("wa-len", 0x90);
    let w_keys_b = signer_keys("wb-len", 0xa0);
    let d_keys = signer_keys("dnp-len", 0xb0);
    let art = sample_artifact("pkg-len", "openssl", "3.5.0", now - 60)?;
    let dig = munio_crypto::digest::try_sha256(b"snap-len")?;

    // 1. EmergencyAgeWaiver justification: exact N passes, N+1 rejected in encoder and verify.
    let waiver_ok = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-len"),
        catalog_digest: dig,
        artifact_id: art.artifact_id.clone(),
        content_digest: art.content_digest,
        approver_a: principal("len-wa-a")?,
        approver_b: principal("len-wa-b")?,
        justification: "j".repeat(MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES),
        issued_at_secs: now - 10,
        expires_at_secs: now + 3_600,
    };
    let w_payload = encode_emergency_waiver_payload(&waiver_ok)?;
    let w_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload.clone(),
        &w_keys_a,
    )?;
    let w_env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload,
        &w_keys_b,
    )?;
    let wa_a = waiver_ok.approver_a.clone();
    let wa_b = waiver_ok.approver_b.clone();
    let auth_w = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &wa_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_a,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &wa_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_b,
        },
    ];
    assert!(
        VerifiedEmergencyAgeWaiver::verify(waiver_ok.clone(), &w_env_a, &w_env_b, &auth_w, &ctx)
            .is_ok()
    );
    let mut waiver_over = waiver_ok;
    waiver_over.justification = "j".repeat(MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES + 1);
    assert!(matches!(
        encode_emergency_waiver_payload(&waiver_over),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(waiver_over, &w_env_a, &w_env_b, &auth_w, &ctx),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    // 2. DecisionNotToPatch justification & compensating_controls: exact N passes, N+1 rejected.
    let dec_ok = DecisionNotToPatch {
        decision_id: String::from("dnp-len-1"),
        tenant_id: t.clone(),
        artifact_id: art.artifact_id.clone(),
        content_digest: art.content_digest,
        target_scope: String::from("site:a"),
        owner: principal("len-owner")?,
        justification: "r".repeat(MAX_DECISION_JUSTIFICATION_BYTES),
        compensating_controls: "c".repeat(MAX_DECISION_COMPENSATING_CONTROLS_BYTES),
        issued_at_secs: now - 10,
        expires_at_secs: now + 3_600,
    };
    let d_payload = encode_decision_not_to_patch_payload(&dec_ok)?;
    let d_env = sign_envelope(SignatureDomain::PatchDecisionNotToPatch, d_payload, &d_keys)?;
    let d_owner = dec_ok.owner.clone();
    let auth_d = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &d_owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &d_keys,
    }];
    assert!(VerifiedDecisionNotToPatch::verify(dec_ok.clone(), &d_env, &auth_d, &ctx).is_ok());

    let mut dec_over_just = dec_ok.clone();
    dec_over_just.justification = "r".repeat(MAX_DECISION_JUSTIFICATION_BYTES + 1);
    assert!(matches!(
        encode_decision_not_to_patch_payload(&dec_over_just),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify(dec_over_just, &d_env, &auth_d, &ctx),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));

    let mut dec_over_ctrl = dec_ok;
    dec_over_ctrl.compensating_controls = "c".repeat(MAX_DECISION_COMPENSATING_CONTROLS_BYTES + 1);
    assert!(matches!(
        encode_decision_not_to_patch_payload(&dec_over_ctrl),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));
    assert!(matches!(
        VerifiedDecisionNotToPatch::verify(dec_over_ctrl, &d_env, &auth_d, &ctx),
        Err(PatchError::InvalidDecisionNotToPatch { .. })
    ));

    // 3. VersionControlRule bounds & canonical trimming at N and N+1.
    let rule_ok = VersionControlRule {
        rule_id: "i".repeat(MAX_CATALOG_ID_BYTES),
        tenant_id: t.clone(),
        artifact_name: "a".repeat(MAX_ARTIFACT_NAME_BYTES),
        kind: VersionControlKind::Pin {
            pinned_version: "v".repeat(MAX_ARTIFACT_VERSION_BYTES),
        },
        owner: principal("rule-owner")?,
        reason: "r".repeat(MAX_VERSION_CONTROL_REASON_BYTES),
        expires_at_secs: now + 3_600,
    };
    assert!(rule_ok.validate().is_ok());
    for bad_rule in [
        VersionControlRule {
            rule_id: format!(" {}", rule_ok.rule_id.chars().take(8).collect::<String>()),
            ..rule_ok.clone()
        },
        VersionControlRule {
            rule_id: "i".repeat(MAX_CATALOG_ID_BYTES + 1),
            ..rule_ok.clone()
        },
        VersionControlRule {
            artifact_name: String::from(" openssl"),
            ..rule_ok.clone()
        },
        VersionControlRule {
            artifact_name: "a".repeat(MAX_ARTIFACT_NAME_BYTES + 1),
            ..rule_ok.clone()
        },
        VersionControlRule {
            reason: "r".repeat(MAX_VERSION_CONTROL_REASON_BYTES + 1),
            ..rule_ok.clone()
        },
        VersionControlRule {
            kind: VersionControlKind::Pin {
                pinned_version: "v".repeat(MAX_ARTIFACT_VERSION_BYTES + 1),
            },
            ..rule_ok.clone()
        },
        VersionControlRule {
            kind: VersionControlKind::Pin {
                pinned_version: String::from(" 1.0.0"),
            },
            ..rule_ok.clone()
        },
        VersionControlRule {
            kind: VersionControlKind::Blocklist {
                blocked_version: "v".repeat(MAX_ARTIFACT_VERSION_BYTES + 1),
            },
            ..rule_ok.clone()
        },
        VersionControlRule {
            kind: VersionControlKind::Blocklist {
                blocked_version: String::from("1.0.0 "),
            },
            ..rule_ok
        },
    ] {
        assert!(matches!(
            bad_rule.validate(),
            Err(PatchError::InvalidField { .. })
        ));
    }

    // 4. encode_offline_bundle_payload rejects invalid target_channel_id / snapshot_id.
    let signer = principal("offline-signer")?;
    assert_eq!(
        encode_offline_bundle_payload(&t, " prod", "snap-1", 1, now + 3_600, &dig, &signer),
        Err(PatchError::InvalidField {
            field: "target_channel_id",
        })
    );
    assert_eq!(
        encode_offline_bundle_payload(
            &t,
            "prod",
            &"s".repeat(MAX_CATALOG_ID_BYTES + 1),
            1,
            now + 3_600,
            &dig,
            &signer,
        ),
        Err(PatchError::InvalidField {
            field: "snapshot_id",
        })
    );
    Ok(())
}

#[test]
fn offline_bundle_context_debug_and_eligibility_edge_branches() -> Result<(), PatchError> {
    let t = tenant();
    let now = 500_000;
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let import_ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &[],
        authorized_catalog_signers: &[],
        crypto: &crypto,
        now_secs: now,
        waivers: &[],
    };
    let debug_text = format!("{import_ctx:?}");
    assert!(debug_text.contains("OfflineBundleImportContext"));
    assert!(debug_text.contains("bundle_signer_count: 0"));
    assert!(debug_text.contains("waiver_count: 0"));

    // Build a snapshot exercising every dependency-failure collapse variant plus young-waiver mismatch.
    let mut dep_excluded = sample_artifact("dep-excl", "excl-pkg", "1.0.0", now - 10_000)?;
    dep_excluded.release_age_policy_secs = 0;
    let mut dep_blocklisted = sample_artifact("dep-bl", "bl-pkg", "2.0.0", now - 10_000)?;
    dep_blocklisted.release_age_policy_secs = 0;
    let mut dep_pinned = sample_artifact("dep-pin", "pin-pkg", "2.0.0", now - 10_000)?;
    dep_pinned.release_age_policy_secs = 0;
    let mut dep_revoked = sample_artifact("dep-rev", "rev-pkg", "1.0.0", now - 10_000)?;
    dep_revoked.release_age_policy_secs = 0;
    dep_revoked.revoked = true;
    let mut dep_missing_leaf = sample_artifact("dep-miss-mid", "miss-mid", "1.0.0", now - 10_000)?;
    dep_missing_leaf.release_age_policy_secs = 0;
    dep_missing_leaf.dependencies = vec![String::from("dep-nonexistent")];
    let mut dep_inapp_leaf =
        sample_artifact("dep-inapp-leaf", "inapp-leaf", "1.0.0", now - 10_000)?;
    dep_inapp_leaf.release_age_policy_secs = 0;
    dep_inapp_leaf.applicable_os_families = BTreeSet::from([String::from("windows-server")]);
    let mut dep_inapp_mid = sample_artifact("dep-inapp-mid", "inapp-mid", "1.0.0", now - 10_000)?;
    dep_inapp_mid.release_age_policy_secs = 0;
    dep_inapp_mid.dependencies = vec![String::from("dep-inapp-leaf")];
    let mut dep_deferred = sample_artifact("dep-defer", "defer-pkg", "1.0.0", now - 10_000)?;
    dep_deferred.release_age_policy_secs = 0;

    let mut top_excl = sample_artifact("top-excl", "top-excl", "1.0.0", now - 10_000)?;
    top_excl.dependencies = vec![String::from("dep-excl")];
    let mut top_bl = sample_artifact("top-bl", "top-bl", "1.0.0", now - 10_000)?;
    top_bl.dependencies = vec![String::from("dep-bl")];
    let mut top_pin = sample_artifact("top-pin", "top-pin", "1.0.0", now - 10_000)?;
    top_pin.dependencies = vec![String::from("dep-pin")];
    let mut top_rev = sample_artifact("top-rev", "top-rev", "1.0.0", now - 10_000)?;
    top_rev.dependencies = vec![String::from("dep-rev")];
    let mut top_miss = sample_artifact("top-miss", "top-miss", "1.0.0", now - 10_000)?;
    top_miss.dependencies = vec![String::from("dep-miss-mid")];
    let mut top_inapp = sample_artifact("top-inapp", "top-inapp", "1.0.0", now - 10_000)?;
    top_inapp.dependencies = vec![String::from("dep-inapp-mid")];
    let mut top_defer = sample_artifact("top-defer", "top-defer", "1.0.0", now - 10_000)?;
    top_defer.dependencies = vec![String::from("dep-defer")];

    let mut young_art = sample_artifact("young-art", "young-pkg", "1.0.0", now - 60)?;
    young_art.release_age_policy_secs = 7_200;

    let mut snap = build_snapshot(vec![
        dep_excluded,
        dep_blocklisted,
        dep_pinned,
        dep_revoked,
        dep_missing_leaf,
        dep_inapp_leaf,
        dep_inapp_mid,
        dep_deferred.clone(),
        top_excl,
        top_bl,
        top_pin,
        top_rev,
        top_miss,
        top_inapp,
        top_defer,
        young_art.clone(),
    ])?;
    snap.created_at_secs = now - 100;
    snap.expires_at_secs = now + 86_400;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let verified_snap = verify_snapshot(snap.clone())?;

    let mut channel = ReleaseChannel {
        channel_id: String::from("prod"),
        tenant_id: t.clone(),
        parent_channel_id: None,
        min_release_age_secs: 0,
        pinned_snapshot_id: snap.snapshot_id.clone(),
        pinned_catalog_digest: Some(snap.catalog_digest),
        pinned_catalog_sequence: snap.catalog_sequence,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        revocation_epoch: 0,
        revoked_artifacts: BTreeSet::new(),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut channels = BTreeMap::from([(channel.channel_id.clone(), channel.clone())]);

    let endpoint = EndpointPatchProfile {
        tenant_id: t.clone(),
        os_family: String::from("linux-debian"),
        target_scope: String::from("ring:prod"),
        installed_artifacts: BTreeSet::new(),
    };

    let owner = principal("owner-edge")?;
    let rules = vec![
        VersionControlRule {
            rule_id: String::from("r-excl"),
            tenant_id: t.clone(),
            artifact_name: String::from("excl-pkg"),
            kind: VersionControlKind::Exclusion,
            owner: owner.clone(),
            reason: String::from("excluded"),
            expires_at_secs: now + 3_600,
        },
        VersionControlRule {
            rule_id: String::from("r-bl"),
            tenant_id: t.clone(),
            artifact_name: String::from("bl-pkg"),
            kind: VersionControlKind::Blocklist {
                blocked_version: String::from("2.0.0"),
            },
            owner: owner.clone(),
            reason: String::from("blocklisted"),
            expires_at_secs: now + 3_600,
        },
        VersionControlRule {
            rule_id: String::from("r-pin"),
            tenant_id: t.clone(),
            artifact_name: String::from("pin-pkg"),
            kind: VersionControlKind::Pin {
                pinned_version: String::from("1.0.0"),
            },
            owner: owner.clone(),
            reason: String::from("pinned"),
            expires_at_secs: now + 3_600,
        },
    ];

    let decision = verify_decision(DecisionNotToPatch {
        decision_id: String::from("dec-defer-1"),
        tenant_id: t.clone(),
        target_scope: String::from("ring:prod"),
        artifact_id: dep_deferred.artifact_id.clone(),
        content_digest: dep_deferred.content_digest,
        owner,
        justification: String::from("deferred for compatibility testing"),
        compensating_controls: String::from("network segmentation"),
        issued_at_secs: now - 10,
        expires_at_secs: now + 3_600,
    })?;

    // Waiver bound to young-art with a mismatched content digest triggers the fallback branch.
    let bad_digest_waiver = verify_waiver(EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: young_art.artifact_id.clone(),
        content_digest: Sha256Digest::from_bytes([0xee; 32]),
        approver_a: principal("approver-a")?,
        approver_b: principal("approver-b")?,
        justification: String::from("emergency waiver with mismatched digest"),
        issued_at_secs: now - 10,
        expires_at_secs: now + 3_600,
    })?;

    let eval_ctx = PatchEligibilityContext {
        rules: &rules,
        decisions: &[decision],
        waivers: &[bad_digest_waiver],
        now_secs: now,
    };

    // Missing artifact fails closed with ArtifactNotFound.
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_snap,
            &channels,
            "prod",
            &endpoint,
            "missing-id",
            &eval_ctx,
        ),
        Err(PatchError::ArtifactNotFound {
            artifact_id: String::from("missing-id"),
        })
    );

    // Every dependency collapse arm maps to the exact expected DependencyBlockKind.
    let r_excl = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-excl",
        &eval_ctx,
    )?;
    assert_eq!(
        r_excl.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-excl"),
            root_cause_artifact_id: String::from("dep-excl"),
            root_cause_kind: DependencyBlockKind::BlockedByExclusion {
                rule_id: String::from("r-excl"),
            },
        }
    );

    let r_bl = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-bl",
        &eval_ctx,
    )?;
    assert_eq!(
        r_bl.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-bl"),
            root_cause_artifact_id: String::from("dep-bl"),
            root_cause_kind: DependencyBlockKind::BlockedByBlocklist {
                rule_id: String::from("r-bl"),
            },
        }
    );

    let r_pin = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-pin",
        &eval_ctx,
    )?;
    assert_eq!(
        r_pin.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-pin"),
            root_cause_artifact_id: String::from("dep-pin"),
            root_cause_kind: DependencyBlockKind::BlockedByPin {
                rule_id: String::from("r-pin"),
                pinned_version: String::from("1.0.0"),
            },
        }
    );

    let r_rev = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-rev",
        &eval_ctx,
    )?;
    assert_eq!(
        r_rev.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-rev"),
            root_cause_artifact_id: String::from("dep-rev"),
            root_cause_kind: DependencyBlockKind::BlockedByRevocation,
        }
    );

    let r_miss = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-miss",
        &eval_ctx,
    )?;
    assert_eq!(
        r_miss.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-miss-mid"),
            root_cause_artifact_id: String::from("dep-miss-mid"),
            root_cause_kind: DependencyBlockKind::BlockedByMissingDependency {
                missing_dependency_id: String::from("dep-nonexistent"),
            },
        }
    );

    let r_inapp = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-inapp",
        &eval_ctx,
    )?;
    assert_eq!(
        r_inapp.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-inapp-mid"),
            root_cause_artifact_id: String::from("dep-inapp-mid"),
            root_cause_kind: DependencyBlockKind::BlockedByInapplicableDependency {
                dependency_id: String::from("dep-inapp-leaf"),
            },
        }
    );

    let r_defer = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "top-defer",
        &eval_ctx,
    )?;
    assert_eq!(
        r_defer.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-defer"),
            root_cause_artifact_id: String::from("dep-defer"),
            root_cause_kind: DependencyBlockKind::DeferredByDecisionNotToPatch {
                decision_id: String::from("dec-defer-1"),
            },
        }
    );

    // Young artifact with mismatched waiver content_digest fails closed as
    // BlockedByInvalidEmergencyWaiver (distinct from plain BlockedByReleaseAge).
    let r_young = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "young-art",
        &eval_ctx,
    )?;
    assert_eq!(
        r_young.installability,
        InstallabilityStatus::BlockedByInvalidEmergencyWaiver {
            observed_age_secs: 60,
            required_age_secs: 7_200,
            reason: "waiver content digest does not match target artifact payload",
        }
    );

    // evaluate_sla_status_for_snapshot pinning mismatch error paths.
    let sla_policy = PatchSlaPolicy {
        critical_max_secs: 86_400,
        important_max_secs: 172_800,
        moderate_max_secs: 604_800,
        low_max_secs: 1_209_600,
        warning_lead_secs: 3_600,
    };
    let sla_ctx = PatchSlaEvaluationContext {
        sla_policy: &sla_policy,
        active_decision: None,
        now_secs: now,
    };

    channel.pinned_snapshot_id = String::from("other-snap");
    channels.insert(channel.channel_id.clone(), channel.clone());
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &endpoint,
            &verified_snap,
            &channels,
            "prod",
            "young-art",
            &sla_ctx
        ),
        Err(PatchError::SnapshotNotPinnedToChannel {
            snapshot_id: snap.snapshot_id.clone(),
            pinned_snapshot_id: String::from("other-snap"),
        })
    );

    channel.pinned_snapshot_id = snap.snapshot_id.clone();
    channel.pinned_catalog_digest = Some(Sha256Digest::from_bytes([0xaa; 32]));
    channels.insert(channel.channel_id.clone(), channel.clone());
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &endpoint,
            &verified_snap,
            &channels,
            "prod",
            "young-art",
            &sla_ctx
        ),
        Err(PatchError::SnapshotDigestNotPinnedToChannel)
    );

    channel.pinned_catalog_digest = Some(snap.catalog_digest);
    channel.pinned_catalog_sequence = snap.catalog_sequence + 1;
    channels.insert(channel.channel_id.clone(), channel);
    assert_eq!(
        evaluate_sla_status_for_snapshot(
            &endpoint,
            &verified_snap,
            &channels,
            "prod",
            "young-art",
            &sla_ctx
        ),
        Err(PatchError::SnapshotSequenceNotPinnedToChannel {
            snapshot_sequence: snap.catalog_sequence,
            pinned_sequence: snap.catalog_sequence + 1,
        })
    );
    Ok(())
}

#[test]
fn decision_waiver_and_version_control_field_boundaries_are_enforced_individually()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let owner = principal("owner-bounds")?;
    let approver_b = principal("approver-b")?;

    // Exact boundary on blocked_version / pinned_version (MAX_ARTIFACT_VERSION_BYTES = 128).
    let max_ver = "v".repeat(MAX_ARTIFACT_VERSION_BYTES);
    let over_ver = "v".repeat(MAX_ARTIFACT_VERSION_BYTES + 1);
    let mut rule = VersionControlRule {
        rule_id: String::from("rule-bounds"),
        tenant_id: t.clone(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Blocklist {
            blocked_version: max_ver.clone(),
        },
        owner: owner.clone(),
        expires_at_secs: 2_000,
        reason: String::from("temporary regression block"),
    };
    rule.validate()?;
    rule.kind = VersionControlKind::Blocklist {
        blocked_version: over_ver.clone(),
    };
    assert_eq!(
        rule.validate(),
        Err(PatchError::InvalidField {
            field: "blocked_version"
        })
    );
    rule.kind = VersionControlKind::Pin {
        pinned_version: max_ver,
    };
    rule.validate()?;
    rule.kind = VersionControlKind::Pin {
        pinned_version: over_ver,
    };
    assert_eq!(
        rule.validate(),
        Err(PatchError::InvalidField {
            field: "pinned_version"
        })
    );

    // Individual field checks on encode_decision_not_to_patch_payload and
    // VerifiedDecisionNotToPatch::verify_with_max_ttl (including precedence over TTL checks).
    let base_decision = DecisionNotToPatch {
        decision_id: String::from("dec-1"),
        tenant_id: t.clone(),
        artifact_id: String::from("art-1"),
        content_digest: Sha256Digest::from_bytes([0x11; 32]),
        target_scope: String::from("scope-1"),
        owner: owner.clone(),
        justification: String::from("validated risk acceptance"),
        compensating_controls: String::from("isolated vlan"),
        issued_at_secs: 1_000,
        expires_at_secs: 2_000,
    };
    let _ = encode_decision_not_to_patch_payload(&base_decision)?;

    let mut d_bad_id = base_decision.clone();
    d_bad_id.decision_id = String::from(" bad");
    assert_eq!(
        encode_decision_not_to_patch_payload(&d_bad_id),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut d_bad_art = base_decision.clone();
    d_bad_art.artifact_id = String::from(" bad");
    assert_eq!(
        encode_decision_not_to_patch_payload(&d_bad_art),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut d_bad_scope = base_decision.clone();
    d_bad_scope.target_scope = String::from(" bad");
    assert_eq!(
        encode_decision_not_to_patch_payload(&d_bad_scope),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut d_bad_just = base_decision.clone();
    d_bad_just.justification = String::from("   ");
    assert_eq!(
        encode_decision_not_to_patch_payload(&d_bad_just),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut d_bad_ctrl = base_decision.clone();
    d_bad_ctrl.compensating_controls = "x".repeat(MAX_DECISION_COMPENSATING_CONTROLS_BYTES + 1);
    assert_eq!(
        encode_decision_not_to_patch_payload(&d_bad_ctrl),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    // Confirm verify_with_max_ttl validates fields before checking max_ttl_secs == 0.
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys = signer_keys("owner-bounds", 0x51);
    let dummy_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        b"dummy".to_vec(),
        &keys,
    )?;
    let auth_owner = AuthorizedSigner {
        tenant_id: &t,
        principal_id: &owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &keys,
    };
    assert_eq!(
        VerifiedDecisionNotToPatch::verify_with_max_ttl(
            d_bad_scope,
            &dummy_env,
            &[auth_owner],
            &crypto,
            0,
        ),
        Err(PatchError::InvalidDecisionNotToPatch {
            reason: "required decision fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    // Individual field checks on encode_emergency_waiver_payload and
    // VerifiedEmergencyAgeWaiver::verify (including precedence over expiration check).
    let base_waiver = EmergencyAgeWaiver {
        tenant_id: t,
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-1"),
        catalog_digest: Sha256Digest::from_bytes([0x22; 32]),
        artifact_id: String::from("art-1"),
        content_digest: Sha256Digest::from_bytes([0x33; 32]),
        approver_a: owner,
        approver_b,
        justification: String::from("active zero-day remediation"),
        issued_at_secs: 1_000,
        expires_at_secs: 2_000,
    };
    let _ = encode_emergency_waiver_payload(&base_waiver)?;

    let mut w_bad_ch = base_waiver.clone();
    w_bad_ch.channel_id = String::from(" bad");
    assert_eq!(
        encode_emergency_waiver_payload(&w_bad_ch),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut w_bad_snap = base_waiver.clone();
    w_bad_snap.snapshot_id = String::from(" bad");
    assert_eq!(
        encode_emergency_waiver_payload(&w_bad_snap),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut w_bad_art = base_waiver.clone();
    w_bad_art.artifact_id = String::from(" bad");
    assert_eq!(
        encode_emergency_waiver_payload(&w_bad_art),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut w_bad_just = base_waiver.clone();
    w_bad_just.justification = "y".repeat(MAX_EMERGENCY_WAIVER_JUSTIFICATION_BYTES + 1);
    assert_eq!(
        encode_emergency_waiver_payload(&w_bad_just),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        })
    );

    let mut w_bad_before_exp = w_bad_snap;
    w_bad_before_exp.expires_at_secs = w_bad_before_exp.issued_at_secs;
    assert_eq!(
        VerifiedEmergencyAgeWaiver::verify(w_bad_before_exp, &dummy_env, &dummy_env, &[], &crypto),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "required waiver fields must be valid canonical identifiers and bounded non-empty text",
        })
    );
    Ok(())
}

#[test]
fn offline_bundle_outer_expiry_enforced_at_promote_and_eligibility_and_sig_precedes_equivocation()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let import_time = 100_000i64;
    let bundle_deadline = 100_001i64;
    let snapshot_deadline = 2_592_000i64;

    let art = sample_artifact("pkg-offline-exp", "openssl", "3.6.0", import_time - 3_600)?;
    let mut snap = build_snapshot(vec![art])?;
    snap.snapshot_id = String::from("snap-offline-exp-1");
    snap.catalog_sequence = 1;
    snap.created_at_secs = import_time - 3_600;
    snap.expires_at_secs = snapshot_deadline;
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;

    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let cat_keys = signer_keys("catalog-exp", 0xC1);
    let bundle_keys = signer_keys("bundle-exp", 0xC2);
    let bundle_signer = principal("exp-bundler")?;

    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &cat_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap.snapshot_id,
            snap.catalog_sequence,
            bundle_deadline,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: bundle_deadline,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env.clone(),
        snapshot: snap.clone(),
    };
    let auth_b = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_c = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &snap.signer_id,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    let imported = import_offline_catalog_bundle(
        &t,
        &channels,
        "prod",
        bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_b,
            authorized_catalog_signers: &auth_c,
            crypto: &ctx,
            now_secs: import_time,
            waivers: &[],
        },
    )?;
    assert_eq!(imported.bundle_expires_at_secs(), bundle_deadline);

    // At bundle_deadline (==) and bundle_deadline + 1 (>), promotion fails closed without
    // mutating any channel even though the inner snapshot expires far in the future.
    for expired_now in [bundle_deadline, bundle_deadline + 1] {
        assert_eq!(
            promote_imported_offline_catalog(&mut channels, &imported, expired_now, &[]),
            Err(PatchError::CatalogSnapshotExpired {
                snapshot_id: String::from("snap-offline-exp-1"),
            })
        );
        assert_eq!(channels["prod"].pinned_catalog_sequence(), 0);
    }

    // At bundle_deadline - 1, promotion and eligibility both succeed.
    let updated = promote_imported_offline_catalog(&mut channels, &imported, import_time, &[])?;
    assert_eq!(updated, vec![String::from("prod")]);
    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let ok_report = evaluate_imported_offline_catalog_eligibility(
        &imported,
        &channels,
        &ep,
        "pkg-offline-exp",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: import_time,
        },
    )?;
    assert_eq!(ok_report.installability, InstallabilityStatus::Installable);

    // Once now_secs reaches bundle_deadline (== and >), eligibility also fails closed.
    for expired_now in [bundle_deadline, bundle_deadline + 1] {
        assert_eq!(
            evaluate_imported_offline_catalog_eligibility(
                &imported,
                &channels,
                &ep,
                "pkg-offline-exp",
                &PatchEligibilityContext {
                    rules: &[],
                    decisions: &[],
                    waivers: &[],
                    now_secs: expired_now,
                },
            ),
            Err(PatchError::CatalogSnapshotExpired {
                snapshot_id: String::from("snap-offline-exp-1"),
            })
        );
    }

    // Forged bundle targeting a sibling unpromoted channel at the same catalog_sequence (1) with
    // a conflicting digest MUST fail with a signature/crypto error, never SequenceDigestEquivocation,
    // whereas an authentically co-signed conflicting bundle DOES trigger SequenceDigestEquivocation.
    channels.insert(
        String::from("staging"),
        ReleaseChannel::new("staging", t.clone(), 0)?,
    );
    let mut conflicting_snap = snap.clone();
    conflicting_snap.snapshot_id = String::from("snap-offline-conflict");
    conflicting_snap.metadata_source = String::from("forged-mirror");
    conflicting_snap.catalog_digest = compute_catalog_snapshot_digest(&conflicting_snap)?;
    let forged_keys = signer_keys("forged-bundle", 0xC3);
    let forged_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "staging",
            &conflicting_snap.snapshot_id,
            conflicting_snap.catalog_sequence,
            bundle_deadline,
            &conflicting_snap.catalog_digest,
            &bundle_signer,
        )?,
        &forged_keys,
    )?;
    let forged_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("staging"),
        catalog_sequence: conflicting_snap.catalog_sequence,
        expires_at_secs: bundle_deadline,
        declared_catalog_digest: conflicting_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: forged_bundle_env,
        snapshot_envelope: snap_env,
        snapshot: conflicting_snap.clone(),
    };
    let forged_err = import_offline_catalog_bundle(
        &t,
        &channels,
        "staging",
        forged_bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &auth_b,
            authorized_catalog_signers: &auth_c,
            crypto: &ctx,
            now_secs: import_time,
            waivers: &[],
        },
    );
    assert!(matches!(forged_err, Err(PatchError::CryptoPolicy(_))));

    let authentic_conflict_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "staging",
            &conflicting_snap.snapshot_id,
            conflicting_snap.catalog_sequence,
            bundle_deadline,
            &conflicting_snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let authentic_conflict_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&conflicting_snap)?,
        &cat_keys,
    )?;
    let authentic_conflict_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("staging"),
        catalog_sequence: conflicting_snap.catalog_sequence,
        expires_at_secs: bundle_deadline,
        declared_catalog_digest: conflicting_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: authentic_conflict_bundle_env,
        snapshot_envelope: authentic_conflict_snap_env,
        snapshot: conflicting_snap,
    };
    assert_eq!(
        import_offline_catalog_bundle(
            &t,
            &channels,
            "staging",
            authentic_conflict_bundle,
            &OfflineBundleImportContext {
                authorized_bundle_signers: &auth_b,
                authorized_catalog_signers: &auth_c,
                crypto: &ctx,
                now_secs: import_time,
                waivers: &[],
            },
        ),
        Err(PatchError::SequenceDigestEquivocation)
    );
    Ok(())
}

#[test]
fn revocation_rotation_preserves_absent_revocations_accepts_tombstones_and_bounds_pending_overflow()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let now = 50_000i64;
    let verifier = DeterministicPatchVerifier;
    let ctx = test_crypto_context(&verifier);
    let cat_keys = signer_keys("cat-tomb", 0xD1);

    let make_snap = |id: &str,
                     seq: u64,
                     artifacts: Vec<ArtifactEntry>|
     -> Result<VerifiedCatalogSnapshot, Box<dyn std::error::Error>> {
        let mut snap = CatalogSnapshot {
            tenant_id: t.clone(),
            snapshot_id: String::from(id),
            catalog_sequence: seq,
            created_at_secs: now - 100,
            expires_at_secs: now + 86_400,
            metadata_source: String::from("vendor-feed"),
            signer_id: principal("catalog-signer")?,
            artifacts: artifacts
                .into_iter()
                .map(|a| (a.artifact_id.clone(), a))
                .collect(),
            catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        };
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&snap)?,
            &cat_keys,
        )?;
        let signer_id = snap.signer_id.clone();
        let auth = [AuthorizedSigner {
            tenant_id: &t,
            principal_id: &signer_id,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &cat_keys,
        }];
        Ok(VerifiedCatalogSnapshot::verify(snap, &env, &auth, &ctx)?)
    };

    // 1. Locally revoked artifact absent from rotation snapshot S cannot be dropped by empty
    //    retained sets, and once preserved still blocks a later snapshot S+1 reintroducing it.
    let clean_art = sample_artifact("pkg-clean", "openssl", "3.0.0", now - 3_600)?;
    let snap1 = make_snap("snap-tomb-1", 1, vec![clean_art.clone()])?;
    let mut channels = BTreeMap::from([(
        String::from("root"),
        ReleaseChannel::new("root", t.clone(), 0)?,
    )]);
    let _ = promote_channel_pointer(&mut channels, "root", &snap1, now, &[])?;
    let _ = cascade_revocation(&mut channels, "root", "pkg-absent-bad")?;

    let snap2 = make_snap("snap-tomb-2", 2, vec![clean_art.clone()])?;
    assert_eq!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "root",
            &snap2,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-absent-bad"),
        })
    );
    let preserved = BTreeSet::from([String::from("pkg-absent-bad")]);
    let _ = rotate_channel_revocation_epoch(
        &mut channels,
        "root",
        &snap2,
        now,
        &[],
        &preserved,
        &BTreeSet::new(),
    )?;
    // Later snapshot S+1 trying to reintroduce `pkg-absent-bad` is still blocked!
    let reintro_art = sample_artifact("pkg-absent-bad", "openssl", "3.0.1", now - 3_600)?;
    let snap3 = make_snap("snap-tomb-3", 3, vec![clean_art.clone(), reintro_art])?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "root", &snap3, now, &[]),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-absent-bad"),
        })
    );

    // 2. Target snapshot carrying revoked tombstones supplies coverage for both own and pending
    //    artifact and digest revocations without requiring them repeated in retained sets.
    let pending_digest = Sha256Digest::from_bytes([0xEE; 32]);
    let mut tomb_art = sample_artifact("pkg-tomb-art", "openssl", "3.0.2", now - 3_600)?;
    tomb_art.revoked = true;
    tomb_art.content_digest = pending_digest;
    let snap_tomb = make_snap("snap-tomb-4", 4, vec![clean_art.clone(), tomb_art])?;
    let tomb_state = ReleaseChannelState {
        channel_id: String::from("tomb-ch"),
        tenant_id: t.clone(),
        pinned_snapshot_id: snap1.snapshot().snapshot_id.clone(),
        pinned_catalog_digest: Some(snap1.snapshot().catalog_digest),
        pinned_catalog_sequence: 1,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::from([String::from("pkg-tomb-art")]),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: BTreeSet::from([String::from("pkg-tomb-art")]),
        pending_quarantined_digests: BTreeSet::from([pending_digest]),
        revocation_epoch: 0,
        revocation_quarantined: true,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut tomb_map = BTreeMap::from([(
        String::from("tomb-ch"),
        ReleaseChannel::restore(tomb_state, &t)?,
    )]);
    let rotated = rotate_channel_revocation_epoch(
        &mut tomb_map,
        "tomb-ch",
        &snap_tomb,
        now,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;
    assert_eq!(rotated, vec![String::from("tomb-ch")]);
    assert!(!tomb_map["tomb-ch"].is_revocation_quarantined());
    assert!(
        tomb_map["tomb-ch"]
            .pending_quarantined_artifacts()
            .is_empty()
    );
    assert!(tomb_map["tomb-ch"].pending_quarantined_digests().is_empty());
    // Tombstones from the target snapshot remain recorded in the compacted revocation sets so a
    // subsequent snapshot omitting the tombstone can never un-revoke them.
    assert_eq!(
        tomb_map["tomb-ch"].revoked_artifacts(),
        &BTreeSet::from([String::from("pkg-tomb-art")])
    );
    assert_eq!(
        tomb_map["tomb-ch"].revoked_content_digests(),
        &BTreeSet::from([pending_digest])
    );

    // 3. Pending quarantine buffer overflow (> MAX_PENDING_QUARANTINE_REVOCATIONS) fails closed
    //    without mutating any channel in the hierarchy (neither parent nor saturated child).
    let full_arts: BTreeSet<String> = (0..MAX_CHANNEL_REVOKED_ARTIFACTS)
        .map(|i| format!("pkg-full-{i:04}"))
        .collect();
    let full_pending_arts: BTreeSet<String> = (0..MAX_PENDING_QUARANTINE_REVOCATIONS)
        .map(|i| format!("pkg-pend-{i:04}"))
        .collect();
    let full_digs: BTreeSet<Sha256Digest> = (0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(i as u32).to_be_bytes());
            bytes[4] = 0xAA;
            Sha256Digest::from_bytes(bytes)
        })
        .collect();
    let full_pending_digs: BTreeSet<Sha256Digest> = (0..MAX_PENDING_QUARANTINE_REVOCATIONS)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(i as u32).to_be_bytes());
            bytes[4] = 0xBB;
            Sha256Digest::from_bytes(bytes)
        })
        .collect();
    let parent_ch = ReleaseChannel::new("parent", t.clone(), 0)?;
    let child_state = ReleaseChannelState {
        channel_id: String::from("child"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: Some(String::from("parent")),
        revoked_artifacts: full_arts,
        revoked_content_digests: full_digs.clone(),
        pending_quarantined_artifacts: full_pending_arts.clone(),
        pending_quarantined_digests: full_pending_digs.clone(),
        revocation_epoch: 0,
        revocation_quarantined: true,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut overflow_map = BTreeMap::from([
        (String::from("parent"), parent_ch),
        (
            String::from("child"),
            ReleaseChannel::restore(child_state, &t)?,
        ),
    ]);
    assert_eq!(
        emergency_cascade_artifact_revocation(&mut overflow_map, "parent", "pkg-overflow-extra"),
        Err(PatchError::InvalidField {
            field: "pending_quarantined_artifacts",
        })
    );
    assert!(
        !overflow_map["parent"]
            .revoked_artifacts()
            .contains("pkg-overflow-extra")
    );
    // Idempotent re-revocation of an already-revoked primary artifact succeeds even when both
    // primary and pending quarantine sets are full.
    let idem_art_out =
        emergency_cascade_artifact_revocation(&mut overflow_map, "parent", "pkg-full-0000")?;
    assert_eq!(
        idem_art_out.revoked_channels,
        vec![String::from("child"), String::from("parent")]
    );
    assert!(idem_art_out.quarantined_channels.is_empty());

    let extra_dig = Sha256Digest::from_bytes([0xCC; 32]);
    assert_eq!(
        emergency_cascade_content_digest_revocation(&mut overflow_map, "parent", extra_dig),
        Err(PatchError::InvalidField {
            field: "pending_quarantined_digests",
        })
    );
    assert!(
        !overflow_map["parent"]
            .revoked_content_digests()
            .contains(&extra_dig)
    );
    // Idempotent re-revocation of an already-revoked primary digest succeeds even when both
    // primary and pending quarantine sets are full.
    if let Some(&existing_dig) = full_digs.iter().next() {
        let idem_dig_out =
            emergency_cascade_content_digest_revocation(&mut overflow_map, "parent", existing_dig)?;
        assert_eq!(
            idem_dig_out.revoked_channels,
            vec![String::from("child"), String::from("parent")]
        );
        assert!(idem_dig_out.quarantined_channels.is_empty());
    }

    // A quarantined channel whose pending buffer is full but primary set still has room accepts
    // new emergency revocations directly into its primary sets.
    let room_primary_state = ReleaseChannelState {
        channel_id: String::from("room-primary"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: BTreeSet::new(),
        revoked_content_digests: BTreeSet::new(),
        pending_quarantined_artifacts: full_pending_arts,
        pending_quarantined_digests: full_pending_digs,
        revocation_epoch: 0,
        revocation_quarantined: true,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut room_primary_map = BTreeMap::from([(
        String::from("room-primary"),
        ReleaseChannel::restore(room_primary_state, &t)?,
    )]);
    let room_art_out = emergency_cascade_artifact_revocation(
        &mut room_primary_map,
        "room-primary",
        "pkg-fits-primary",
    )?;
    assert_eq!(
        room_art_out.revoked_channels,
        vec![String::from("room-primary")]
    );
    assert!(
        room_primary_map["room-primary"]
            .revoked_artifacts()
            .contains("pkg-fits-primary")
    );
    let room_dig_out = emergency_cascade_content_digest_revocation(
        &mut room_primary_map,
        "room-primary",
        extra_dig,
    )?;
    assert_eq!(
        room_dig_out.revoked_channels,
        vec![String::from("room-primary")]
    );
    assert!(
        room_primary_map["room-primary"]
            .revoked_content_digests()
            .contains(&extra_dig)
    );
    Ok(())
}

#[test]
fn catalog_identifiers_reject_interior_whitespace_control_and_invisible_unicode()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let zwsp_id = String::from_utf8(vec![b'p', b'r', 0xE2, 0x80, 0x8B, b'o', b'd'])?;
    for bad_id in ["a b", "a\tb", "a\nb", zwsp_id.as_str()] {
        assert_eq!(
            ReleaseChannel::new(bad_id, t.clone(), 0),
            Err(PatchError::InvalidField {
                field: "channel_id",
            })
        );
        let bad_art = sample_artifact(bad_id, "openssl", "1.0.0", 1_000)?;
        let bad_snap = build_snapshot(vec![bad_art])?;
        assert_eq!(
            bad_snap.validate_basic_bounds(),
            Err(PatchError::InvalidField {
                field: "artifact_entry",
            })
        );
        let bad_state = ReleaseChannelState {
            channel_id: String::from("valid-ch"),
            tenant_id: t.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs: 0,
            parent_channel_id: None,
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            pending_quarantined_artifacts: BTreeSet::from([String::from(bad_id)]),
            pending_quarantined_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: false,
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        };
        assert_eq!(
            ReleaseChannel::restore(bad_state, &t),
            Err(PatchError::InvalidField {
                field: "pending_quarantined_artifacts",
            })
        );
    }
    Ok(())
}

#[test]
fn revocation_overflow_recovery_via_durable_archive_across_artifact_ids_and_content_digests()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Mutex;

    struct TamperedArchive {
        inner: InMemoryDurableRevocationArchive,
        forge_state_digest: Mutex<bool>,
        forge_history_digest: Mutex<bool>,
        drop_artifact_on_export: Mutex<Option<String>>,
        rollback_checkpoint_gen: Mutex<bool>,
        return_none_checkpoint: Mutex<bool>,
        return_none_export: Mutex<bool>,
    }

    impl TamperedArchive {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRevocationArchive::new(id)?,
                forge_state_digest: Mutex::new(false),
                forge_history_digest: Mutex::new(false),
                drop_artifact_on_export: Mutex::new(None),
                rollback_checkpoint_gen: Mutex::new(false),
                return_none_checkpoint: Mutex::new(false),
                return_none_export: Mutex::new(false),
            })
        }
    }

    impl DurableRevocationArchive for TamperedArchive {
        fn archive_id(&self) -> &str {
            self.inner.archive_id()
        }

        fn checkpoint(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            if self.return_none_checkpoint.lock().is_ok_and(|g| *g) {
                return Ok(None);
            }
            let mut cp = self.inner.checkpoint(tenant_id, channel_id)?;
            if let Some(ref mut c) = cp {
                if self.rollback_checkpoint_gen.lock().is_ok_and(|g| *g) {
                    c.generation = c.generation.saturating_sub(1);
                }
                if self.forge_state_digest.lock().is_ok_and(|g| *g) {
                    c.state_digest = Sha256Digest::from_bytes([0xEE; 32]);
                }
                if self.forge_history_digest.lock().is_ok_and(|g| *g) {
                    c.history_digest = Sha256Digest::from_bytes([0xDD; 32]);
                }
            }
            Ok(cp)
        }

        fn commit_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            expected_previous: Option<&RevocationArchiveCheckpoint>,
            artifacts: &BTreeSet<String>,
            content_digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            let mut cp = self.inner.commit_revocations(
                tenant_id,
                channel_id,
                expected_previous,
                artifacts,
                content_digests,
            )?;
            if self.forge_history_digest.lock().is_ok_and(|g| *g) {
                cp.history_digest = Sha256Digest::from_bytes([0xCC; 32]);
            }
            Ok(cp)
        }

        fn export_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            if self.return_none_export.lock().is_ok_and(|g| *g) {
                return Ok(None);
            }
            let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
            if let Some(ref mut s) = snap
                && let Ok(guard) = self.drop_artifact_on_export.lock()
                && let Some(ref drop_id) = *guard
            {
                s.revoked_artifacts.remove(drop_id);
            }
            Ok(snap)
        }

        fn export_revocations_at_generation(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            generation: u64,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            self.inner
                .export_revocations_at_generation(tenant_id, channel_id, generation)
        }
    }

    let t = tenant();
    let mut full_arts = BTreeSet::new();
    let mut full_digs = BTreeSet::new();
    for i in 0..MAX_CHANNEL_REVOKED_ARTIFACTS {
        full_arts.insert(format!("hist-art-{i:04}"));
        let dig = munio_crypto::digest::try_sha256(format!("hist-dig-{i:04}").as_bytes())?;
        full_digs.insert(dig);
    }
    let evicted_hist_art = String::from("hist-art-0000");
    let evicted_hist_dig = munio_crypto::digest::try_sha256(b"hist-dig-0000")?;
    let retained_art = String::from("hist-art-4095");
    let retained_dig = munio_crypto::digest::try_sha256(b"hist-dig-4095")?;
    let overflow_art = String::from("overflow-art-4097");
    let overflow_dig = munio_crypto::digest::try_sha256(b"overflow-dig-4097")?;

    let prod_state = ReleaseChannelState {
        channel_id: String::from("prod"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: None,
        revoked_artifacts: full_arts,
        revoked_content_digests: full_digs,
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let prod_ch = ReleaseChannel::restore(prod_state, &t)?;
    let child_ch = ReleaseChannel::new_child("prod-child", &prod_ch, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("prod"), prod_ch),
        (String::from("prod-child"), child_ch),
    ]);

    // Trigger REAL overflow (4,096 + 1) on BOTH artifact IDs and content digests.
    let art_out = emergency_cascade_artifact_revocation(&mut channels, "prod", &overflow_art)?;
    assert_eq!(art_out.quarantined_channels, vec!["prod", "prod-child"]);
    let dig_out = emergency_cascade_content_digest_revocation(&mut channels, "prod", overflow_dig)?;
    assert_eq!(dig_out.quarantined_channels, vec!["prod", "prod-child"]);
    assert!(channels["prod"].is_revocation_quarantined());
    assert!(channels["prod-child"].is_revocation_quarantined());

    // Build clean snapshot for recovery rotation.
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("rot", 0x31);
    let bundle_keys = signer_keys("rot-bundle", 0x32);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let bundle_signer = PrincipalId::parse("svc:bundle-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let mk_verified = |id: &str,
                       seq: u64,
                       arts: Vec<ArtifactEntry>|
     -> Result<VerifiedCatalogSnapshot, PatchError> {
        let mut map = BTreeMap::new();
        for a in arts {
            map.insert(a.artifact_id.clone(), a);
        }
        let mut s = CatalogSnapshot {
            snapshot_id: String::from(id),
            tenant_id: t.clone(),
            catalog_sequence: seq,
            catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: map,
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&s)?,
            &keys,
        )?;
        VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)
    };

    let clean_art = sample_artifact("pkg-clean-1", "curl", "8.10.0", 1_000)?;
    let snap_clean_1 = mk_verified("snap-clean-1", 1, vec![clean_art.clone()])?;

    // Without durable archive, rotation cannot recover from 4,097 overflow.
    let retained_arts = BTreeSet::from([retained_art.clone()]);
    let retained_digs = BTreeSet::from([retained_dig]);
    assert!(
        rotate_channel_revocation_epoch(
            &mut channels,
            "prod",
            &snap_clean_1,
            10_000,
            &[],
            &retained_arts,
            &retained_digs,
        )
        .is_err()
    );

    // With durable archive, rotation persists ALL 4,097 artifact IDs + 4,097 content digests,
    // compacts working set to retained entries, pins checkpoint, and clears quarantine.
    let archive = TamperedArchive::new("rev-archive-1")?;
    let rotated_prod = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap_clean_1,
        10_000,
        &[],
        &retained_arts,
        &retained_digs,
        Some(&archive),
    )?;
    assert_eq!(rotated_prod, vec!["prod", "prod-child"]);
    assert_eq!(channels["prod"].revocation_epoch(), 1);
    assert!(!channels["prod"].is_revocation_quarantined());
    assert!(channels["prod-child"].is_revocation_quarantined());
    assert_eq!(channels["prod"].revoked_artifacts().len(), 1);
    assert_eq!(channels["prod"].revoked_content_digests().len(), 1);
    assert!(channels["prod"].pending_quarantined_artifacts().is_empty());
    assert!(channels["prod"].pending_quarantined_digests().is_empty());
    let prod_cp_1 = channels["prod"]
        .revocation_archive_checkpoint()
        .cloned()
        .ok_or("expected pinned revocation archive checkpoint")?;
    assert_eq!(prod_cp_1.archive_id, "rev-archive-1");
    assert_eq!(prod_cp_1.generation, 1);

    // Recover child channel as well using the same archive.
    let rotated_child = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod-child",
        &snap_clean_1,
        10_000,
        &[],
        &retained_arts,
        &retained_digs,
        Some(&archive),
    )?;
    assert_eq!(rotated_child, vec!["prod-child"]);
    assert_eq!(channels["prod-child"].revocation_epoch(), 2);
    assert!(!channels["prod-child"].is_revocation_quarantined());

    // Calling without archive fails closed on BOTH root and child now that checkpoints are pinned.
    let clean_art_2 = sample_artifact("pkg-clean-2", "curl", "8.10.1", 1_000)?;
    let snap_clean_2 = mk_verified("snap-clean-2", 2, vec![clean_art_2.clone()])?;
    assert!(matches!(
        promote_channel_pointer(&mut channels, "prod", &snap_clean_2, 10_000, &[]),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        promote_channel_pointer(&mut channels, "prod-child", &snap_clean_2, 10_000, &[]),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // Historical evicted artifact ID, overflow 4097th artifact ID, historical evicted digest,
    // and overflow 4097th digest are ALL STILL REJECTED on promote (root AND child).
    let replayed_hist_art = sample_artifact(&evicted_hist_art, "pkg", "1.0.0", 1_000)?;
    let snap_hist_art = mk_verified("snap-hist-art", 2, vec![replayed_hist_art])?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod",
            &snap_hist_art,
            10_000,
            &[],
            Some(&archive),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: evicted_hist_art.clone(),
        })
    );
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod-child",
            &snap_hist_art,
            10_000,
            &[],
            Some(&archive),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: evicted_hist_art.clone(),
        })
    );

    let replayed_overflow_art = sample_artifact(&overflow_art, "pkg", "1.0.0", 1_000)?;
    let snap_overflow_art = mk_verified("snap-overflow-art", 2, vec![replayed_overflow_art])?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod",
            &snap_overflow_art,
            10_000,
            &[],
            Some(&archive),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: overflow_art.clone(),
        })
    );

    let mut replayed_hist_dig = sample_artifact("pkg-renamed-hist", "pkg", "1.0.0", 1_000)?;
    replayed_hist_dig.content_digest = evicted_hist_dig;
    let snap_hist_dig = mk_verified("snap-hist-dig", 2, vec![replayed_hist_dig])?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod-child",
            &snap_hist_dig,
            10_000,
            &[],
            Some(&archive),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-renamed-hist"),
        })
    );

    let mut replayed_overflow_dig = sample_artifact("pkg-renamed-overflow", "pkg", "1.0.0", 1_000)?;
    replayed_overflow_dig.content_digest = overflow_dig;
    let snap_overflow_dig = mk_verified("snap-overflow-dig", 2, vec![replayed_overflow_dig])?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod",
            &snap_overflow_dig,
            10_000,
            &[],
            Some(&archive),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-renamed-overflow"),
        })
    );

    // Clean snapshot promotes cleanly with archive on BOTH root and child!
    let updated = promote_channel_pointer_with_archive(
        &mut channels,
        "prod",
        &snap_clean_2,
        10_000,
        &[],
        Some(&archive),
    )?;
    assert_eq!(updated, vec!["prod", "prod-child"]);
    let updated_child = promote_channel_pointer_with_archive(
        &mut channels,
        "prod-child",
        &snap_clean_2,
        10_000,
        &[],
        Some(&archive),
    )?;
    assert_eq!(updated_child, vec!["prod-child"]);

    // Eligibility and SLA evaluation consult archived revocations and fail closed without archive.
    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let elig_ctx = PatchEligibilityContext {
        rules: &[],
        decisions: &[],
        waivers: &[],
        now_secs: 10_000,
    };
    let elig_clean = evaluate_patch_eligibility_with_archive(
        &snap_clean_2,
        &channels,
        "prod-child",
        &ep,
        "pkg-clean-2",
        &elig_ctx,
        Some(&archive),
    )?;
    assert_eq!(elig_clean.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(elig_clean.installability, InstallabilityStatus::Installable);
    assert!(matches!(
        evaluate_patch_eligibility(
            &snap_clean_2,
            &channels,
            "prod-child",
            &ep,
            "pkg-clean-2",
            &elig_ctx
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    let sla_policy = PatchSlaPolicy {
        critical_max_secs: 7 * 86_400,
        important_max_secs: 14 * 86_400,
        moderate_max_secs: 30 * 86_400,
        low_max_secs: 60 * 86_400,
        warning_lead_secs: 86_400,
    };
    let sla_ctx = PatchSlaEvaluationContext {
        sla_policy: &sla_policy,
        active_decision: None,
        now_secs: 10_000,
    };
    assert!(matches!(
        evaluate_sla_status_for_snapshot(
            &ep,
            &snap_clean_2,
            &channels,
            "prod-child",
            "pkg-clean-2",
            &sla_ctx,
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let mut ep_installed = ep.clone();
    ep_installed
        .installed_artifacts
        .insert(String::from("pkg-clean-2"));
    assert_eq!(
        evaluate_sla_status_for_snapshot_with_archive(
            &ep_installed,
            &snap_clean_2,
            &channels,
            "prod-child",
            "pkg-clean-2",
            &sla_ctx,
            Some(&archive),
        )?,
        PatchSlaStatus::Remediated
    );

    // Offline import with archive rejects historical revoked snapshot and imports clean snapshot.
    let snap_clean_3_raw = {
        let mut map = BTreeMap::new();
        let a = sample_artifact("pkg-clean-3", "curl", "8.10.2", 1_000)?;
        map.insert(a.artifact_id.clone(), a);
        let mut s = CatalogSnapshot {
            snapshot_id: String::from("snap-clean-3"),
            tenant_id: t.clone(),
            catalog_sequence: 3,
            catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: map,
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        s
    };
    let snap_clean_3_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap_clean_3_raw)?,
        &keys,
    )?;
    let bundle_clean_3_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &snap_clean_3_raw.snapshot_id,
            snap_clean_3_raw.catalog_sequence,
            snap_clean_3_raw.expires_at_secs,
            &snap_clean_3_raw.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle_clean_3 = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap_clean_3_raw.catalog_sequence,
        expires_at_secs: snap_clean_3_raw.expires_at_secs,
        declared_catalog_digest: snap_clean_3_raw.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_clean_3_env,
        snapshot_envelope: snap_clean_3_env,
        snapshot: snap_clean_3_raw,
    };
    let import_ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &auth_bundle,
        authorized_catalog_signers: &auth,
        crypto: &crypto,
        now_secs: 10_000,
        waivers: &[],
    };
    assert!(matches!(
        import_offline_catalog_bundle(&t, &channels, "prod", bundle_clean_3.clone(), &import_ctx),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let imported_3 = import_offline_catalog_bundle_with_archive(
        &t,
        &channels,
        "prod",
        bundle_clean_3.clone(),
        &import_ctx,
        Some(&archive),
    )?;
    let promoted_3 = promote_imported_offline_catalog_with_archive(
        &mut channels,
        &imported_3,
        10_000,
        &[],
        Some(&archive),
    )?;
    assert_eq!(promoted_3, vec!["prod", "prod-child"]);

    // Second rotation chains generation 1 -> 2, archives `pkg-clean-2` revocation on `prod`
    // while `prod-child` remains pinned to `snap_clean_2`, and proves inherited archived
    // revocations block installability and prevent revoked-artifact SLA remediation.
    let _ = channels
        .get_mut("prod")
        .ok_or("missing prod")?
        .revoked_artifacts
        .insert(String::from("pkg-clean-2"));
    let snap_clean_4 = mk_verified(
        "snap-clean-4",
        4,
        vec![sample_artifact("pkg-clean-4", "curl", "8.10.3", 1_000)?],
    )?;
    let rotated_prod_2 = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap_clean_4,
        10_000,
        &[],
        &retained_arts,
        &retained_digs,
        Some(&archive),
    )?;
    assert_eq!(rotated_prod_2, vec!["prod", "prod-child"]);
    assert_eq!(channels["prod"].revocation_epoch(), 2);
    assert!(!channels["prod"].revoked_artifacts().contains("pkg-clean-2"));
    let elig_child_archived_rev = evaluate_patch_eligibility_with_archive(
        &snap_clean_2,
        &channels,
        "prod-child",
        &ep,
        "pkg-clean-2",
        &elig_ctx,
        Some(&archive),
    )?;
    assert_eq!(
        elig_child_archived_rev.installability,
        InstallabilityStatus::BlockedByRevocation
    );
    assert!(matches!(
        evaluate_sla_status_for_snapshot_with_archive(
            &ep_installed,
            &snap_clean_2,
            &channels,
            "prod-child",
            "pkg-clean-2",
            &sla_ctx,
            Some(&archive),
        )?,
        PatchSlaStatus::WithinSla { .. }
    ));
    let prod_cp_2 = channels["prod"]
        .revocation_archive_checkpoint()
        .cloned()
        .ok_or("expected generation 2 checkpoint")?;
    assert_eq!(prod_cp_2.generation, 2);
    assert_ne!(prod_cp_2.history_digest, prod_cp_1.history_digest);

    // Anchored restore verifies required historical revocations through the durable archive
    // and enforces min_revocation_archive_checkpoint.
    let prod_saved = channels["prod"].snapshot_state();
    let restore_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 4,
        min_sequence_floor_digest: Some(snap_clean_4.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 2,
        required_revoked_artifacts: BTreeSet::from([
            evicted_hist_art.clone(),
            overflow_art.clone(),
        ]),
        required_revoked_content_digests: BTreeSet::from([evicted_hist_dig, overflow_dig]),
        required_sequence_digests: BTreeMap::from([(1, snap_clean_1.snapshot().catalog_digest)]),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: Some(prod_cp_2.clone()),
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert!(
        ReleaseChannel::restore_anchored_with_archive(
            prod_saved.clone(),
            &t,
            &restore_anchor,
            Some(&archive),
        )
        .is_ok()
    );
    // Missing archive fails closed on anchored restore.
    assert!(matches!(
        ReleaseChannel::restore_anchored(prod_saved.clone(), &t, &restore_anchor),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    // Rolled-back restored checkpoint fails closed.
    let mut rolled_cp_state = prod_saved.clone();
    rolled_cp_state.revocation_archive_checkpoint = Some(prod_cp_1);
    assert!(matches!(
        ReleaseChannel::restore_anchored_with_archive(
            rolled_cp_state,
            &t,
            &restore_anchor,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // Tampered archive checks fail closed (wrong archive_id, rolled-back gen, forged state_digest,
    // dropped artifact on export, missing export, missing checkpoint).
    let wrong_archive = InMemoryDurableRevocationArchive::new("other-archive")?;
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&wrong_archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    if let Ok(mut g) = archive.rollback_checkpoint_gen.lock() {
        *g = true;
    }
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    if let Ok(mut g) = archive.rollback_checkpoint_gen.lock() {
        *g = false;
    }

    if let Ok(mut g) = archive.forge_state_digest.lock() {
        *g = true;
    }
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    if let Ok(mut g) = archive.forge_state_digest.lock() {
        *g = false;
    }

    if let Ok(mut g) = archive.drop_artifact_on_export.lock() {
        *g = Some(evicted_hist_art);
    }
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    if let Ok(mut g) = archive.drop_artifact_on_export.lock() {
        *g = None;
    }

    if let Ok(mut g) = archive.return_none_export.lock() {
        *g = true;
    }
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    if let Ok(mut g) = archive.return_none_export.lock() {
        *g = false;
    }

    if let Ok(mut g) = archive.return_none_checkpoint.lock() {
        *g = true;
    }
    assert!(matches!(
        evaluate_patch_eligibility_with_archive(
            &snap_clean_4,
            &channels,
            "prod",
            &ep,
            "pkg-clean-4",
            &elig_ctx,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    Ok(())
}

#[test]
fn catalog_and_rule_whitespace_canonicalization_rejects_untrimmed_names_and_versions()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    for bad_name in [" openssl", "openssl ", "\topenssl", "open\nssl"] {
        let art = sample_artifact("pkg-ws", bad_name, "3.0.1", 1_000)?;
        let snap = build_snapshot(vec![art])?;
        assert_eq!(
            snap.validate_basic_bounds(),
            Err(PatchError::InvalidField {
                field: "artifact_entry",
            })
        );
    }
    for bad_ver in [" 3.0.1", "3.0.1 ", "3.0.1\t", "3.0\r.1"] {
        let art = sample_artifact("pkg-ws", "openssl", bad_ver, 1_000)?;
        let snap = build_snapshot(vec![art])?;
        assert_eq!(
            snap.validate_basic_bounds(),
            Err(PatchError::InvalidField {
                field: "artifact_entry",
            })
        );
    }

    let owner = PrincipalId::parse("usr:patch-admin")?;
    let clean_art = sample_artifact("pkg-ssl", "openssl", "3.0.1", 1_000)?;
    let verified = verify_snapshot(build_snapshot(vec![clean_art])?)?;
    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    promote_channel_pointer(&mut channels, "prod", &verified, 10_000, &[])?;
    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    // Untrimmed rule name/version and control chars are rejected identically to catalog entries.
    for (name, kind) in [
        (
            "openssl ",
            VersionControlKind::Blocklist {
                blocked_version: String::from("3.0.1"),
            },
        ),
        (
            " openssl",
            VersionControlKind::Blocklist {
                blocked_version: String::from("3.0.1"),
            },
        ),
        (
            "open\nssl",
            VersionControlKind::Blocklist {
                blocked_version: String::from("3.0.1"),
            },
        ),
        (
            "openssl",
            VersionControlKind::Blocklist {
                blocked_version: String::from("3.0.1 "),
            },
        ),
        (
            "openssl",
            VersionControlKind::Pin {
                pinned_version: String::from(" 3.0.1"),
            },
        ),
        (
            "openssl",
            VersionControlKind::Pin {
                pinned_version: String::from("3.0\n1"),
            },
        ),
    ] {
        let bad_rule = VersionControlRule {
            rule_id: String::from("rule-ws"),
            tenant_id: t.clone(),
            artifact_name: String::from(name),
            kind,
            owner: owner.clone(),
            reason: String::from("canonicalization test"),
            expires_at_secs: 100_000,
        };
        assert!(matches!(
            evaluate_patch_eligibility(
                &verified,
                &channels,
                "prod",
                &ep,
                "pkg-ssl",
                &PatchEligibilityContext {
                    rules: &[bad_rule],
                    decisions: &[],
                    waivers: &[],
                    now_secs: 10_000,
                },
            ),
            Err(PatchError::InvalidField { .. })
        ));
    }
    Ok(())
}

#[test]
fn historical_sequence_digest_equivocation_rejected_after_all_live_pins_advance()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("hist-seq", 0x34);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let mk_verified =
        |id: &str, seq: u64, ver: &str| -> Result<VerifiedCatalogSnapshot, PatchError> {
            let art = sample_artifact(&format!("pkg-{id}"), "openssl", ver, 1_000)?;
            let mut s = CatalogSnapshot {
                snapshot_id: String::from(id),
                tenant_id: t.clone(),
                catalog_sequence: seq,
                catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
                created_at_secs: 1_000,
                expires_at_secs: 100_000,
                signer_id: signer.clone(),
                metadata_source: String::from("mirror"),
                artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
            };
            s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
            let env = sign_envelope(
                SignatureDomain::PatchCatalogSnapshot,
                encode_catalog_snapshot_payload(&s)?,
                &keys,
            )?;
            VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)
        };

    let snap1_legit = mk_verified("s1-legit", 1, "1.0.0")?;
    let snap2 = mk_verified("s2", 2, "2.0.0")?;
    let snap1_equiv = mk_verified("s1-equiv", 1, "1.0.1-evil")?;

    let mut channels = BTreeMap::from([
        (
            String::from("root-a"),
            ReleaseChannel::new("root-a", t.clone(), 0)?,
        ),
        (
            String::from("root-b"),
            ReleaseChannel::new("root-b", t.clone(), 0)?,
        ),
    ]);
    // Advance root-a from sequence 1 -> sequence 2 so NO channel retains sequence 1 as a live pin.
    promote_channel_pointer(&mut channels, "root-a", &snap1_legit, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "root-a", &snap2, 10_000, &[])?;
    assert_eq!(channels["root-a"].pinned_catalog_sequence(), 2);
    assert_eq!(
        channels["root-a"].observed_sequence_digests().get(&1),
        Some(&snap1_legit.snapshot().catalog_digest)
    );

    // Independent root-b cannot promote a conflicting digest for historical sequence 1.
    assert_eq!(
        promote_channel_pointer(&mut channels, "root-b", &snap1_equiv, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    // Independent root-b CAN promote the legitimate historical sequence 1 digest.
    promote_channel_pointer(&mut channels, "root-b", &snap1_legit, 10_000, &[])?;

    // ChannelMonotonicAnchor::required_sequence_digests rejects dropped or conflicting history.
    let saved_a = channels["root-a"].snapshot_state();
    let seq_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 2,
        min_sequence_floor_digest: Some(snap2.snapshot().catalog_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::from([(1, snap1_legit.snapshot().catalog_digest)]),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert!(ReleaseChannel::restore_anchored(saved_a.clone(), &t, &seq_anchor).is_ok());

    let mut dropped_hist = saved_a.clone();
    dropped_hist.observed_sequence_digests.remove(&1);
    assert_eq!(
        ReleaseChannel::restore_anchored(dropped_hist, &t, &seq_anchor),
        Err(PatchError::SequenceDigestEquivocation)
    );

    let mut altered_hist = saved_a;
    altered_hist
        .observed_sequence_digests
        .insert(1, snap1_equiv.snapshot().catalog_digest);
    assert_eq!(
        ReleaseChannel::restore_anchored(altered_hist, &t, &seq_anchor),
        Err(PatchError::SequenceDigestEquivocation)
    );
    Ok(())
}

#[test]
fn offline_import_verifies_signatures_before_sequence_rollback_and_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let catalog_keys = signer_keys("sig-first-cat", 0x35);
    let bundle_keys = signer_keys("sig-first-bun", 0x36);
    let crypto = test_crypto_context(&verifier);
    let catalog_signer = PrincipalId::parse("svc:catalog-publisher")?;
    let bundle_signer = PrincipalId::parse("svc:bundle-publisher")?;
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];
    let auth_catalog = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &catalog_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &catalog_keys,
    }];

    // Channel pinned at sequence 5.
    let mut prod = ReleaseChannel::new("prod", t.clone(), 0)?;
    prod.pinned_catalog_sequence = 5;
    prod.pinned_catalog_digest = Some(munio_crypto::digest::try_sha256(b"pinned-seq-5")?);
    let channels = BTreeMap::from([(String::from("prod"), prod)]);

    // Construct an expired, stale (seq 3 < 5) snapshot.
    let art = sample_artifact("pkg-stale", "openssl", "1.0.0", 1_000)?;
    let mut stale_snap = CatalogSnapshot {
        snapshot_id: String::from("snap-stale-3"),
        tenant_id: t.clone(),
        catalog_sequence: 3,
        catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
        created_at_secs: 1_000,
        expires_at_secs: 2_000,
        signer_id: catalog_signer.clone(),
        metadata_source: String::from("mirror"),
        artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
    };
    stale_snap.catalog_digest = compute_catalog_snapshot_digest(&stale_snap)?;
    let valid_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&stale_snap)?,
        &catalog_keys,
    )?;
    let valid_bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &stale_snap.snapshot_id,
            stale_snap.catalog_sequence,
            stale_snap.expires_at_secs,
            &stale_snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let import_ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &auth_bundle,
        authorized_catalog_signers: &auth_catalog,
        crypto: &crypto,
        now_secs: 10_000,
        waivers: &[],
    };

    // 1. Forged bundle signature on stale/expired bundle fails cryptographic verification,
    //    NEVER disclosing CatalogSequenceRollback or CatalogSnapshotExpired.
    let mut bad_bundle_sig = valid_bundle_env.clone();
    if let Some(comp) = bad_bundle_sig.components.first_mut()
        && let Some(first_byte) = comp.signature.first_mut()
    {
        *first_byte ^= 0xFF;
    }
    let forged_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: 3,
        expires_at_secs: 2_000,
        declared_catalog_digest: stale_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bad_bundle_sig,
        snapshot_envelope: valid_snap_env.clone(),
        snapshot: stale_snap.clone(),
    };
    assert!(matches!(
        import_offline_catalog_bundle(&t, &channels, "prod", forged_bundle, &import_ctx),
        Err(PatchError::CryptoPolicy(_) | PatchError::UnverifiedCatalogSignature)
    ));

    // 2. Valid bundle signature wrapping a forged snapshot signature ALSO fails authentication
    //    before sequence rollback or expiry.
    let mut bad_snap_sig = valid_snap_env.clone();
    if let Some(comp) = bad_snap_sig.components.first_mut()
        && let Some(first_byte) = comp.signature.first_mut()
    {
        *first_byte ^= 0xFF;
    }
    let forged_snap_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: 3,
        expires_at_secs: 2_000,
        declared_catalog_digest: stale_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: valid_bundle_env.clone(),
        snapshot_envelope: bad_snap_sig,
        snapshot: stale_snap.clone(),
    };
    assert!(matches!(
        import_offline_catalog_bundle(&t, &channels, "prod", forged_snap_bundle, &import_ctx),
        Err(PatchError::CryptoPolicy(_) | PatchError::UnverifiedCatalogSignature)
    ));

    // 3. Only once BOTH outer bundle and embedded snapshot signatures verify does sequence
    //    rollback execute.
    let authentic_stale = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: 3,
        expires_at_secs: 2_000,
        declared_catalog_digest: stale_snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: valid_bundle_env,
        snapshot_envelope: valid_snap_env,
        snapshot: stale_snap,
    };
    assert_eq!(
        import_offline_catalog_bundle(&t, &channels, "prod", authentic_stale, &import_ctx),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 5,
            candidate_sequence: 3,
        })
    );
    Ok(())
}

#[test]
fn revocation_archive_and_observed_sequence_validation_and_fault_injection_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Mutex;

    let t = tenant();
    let other_t = TenantId::from_bytes([0xBB; 16]);
    let dig1 = munio_crypto::digest::try_sha256(b"rev-dig-1")?;
    let dig2 = munio_crypto::digest::try_sha256(b"rev-dig-2")?;
    let arts = BTreeSet::from([String::from("art-1")]);
    let digs = BTreeSet::from([dig1]);

    // 1. Digest & checkpoint validation guards.
    assert!(matches!(
        compute_revocation_archive_state_digest(&t, "bad id", &arts, &digs),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        compute_revocation_archive_state_digest(
            &t,
            "prod",
            &BTreeSet::from([String::from("bad art")]),
            &digs,
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let state_dig = compute_revocation_archive_state_digest(&t, "prod", &arts, &digs)?;
    assert!(matches!(
        compute_revocation_archive_history_digest("bad arch", &t, "prod", 1, None, 1, 1, state_dig),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        compute_revocation_archive_history_digest("arch-1", &t, "bad ch", 1, None, 1, 1, state_dig),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        compute_revocation_archive_history_digest("arch-1", &t, "prod", 0, None, 1, 1, state_dig),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        compute_revocation_archive_history_digest(
            "arch-1",
            &t,
            "prod",
            1,
            Some(dig1),
            1,
            1,
            state_dig,
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        compute_revocation_archive_history_digest("arch-1", &t, "prod", 2, None, 1, 1, state_dig),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let hist_dig =
        compute_revocation_archive_history_digest("arch-1", &t, "prod", 1, None, 1, 1, state_dig)?;

    let valid_cp = RevocationArchiveCheckpoint {
        archive_id: String::from("arch-1"),
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        generation: 1,
        artifact_count: 1,
        digest_count: 1,
        state_digest: state_dig,
        history_digest: hist_dig,
    };
    valid_cp.validate(&t, "prod")?;
    assert_eq!(
        valid_cp.validate(&other_t, "prod"),
        Err(PatchError::TenantMismatch)
    );
    assert!(matches!(
        valid_cp.validate(&t, "other-ch"),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let mut bad_cp = valid_cp.clone();
    bad_cp.archive_id = String::from("bad arch");
    assert!(matches!(
        bad_cp.validate(&t, "prod"),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let mut zero_gen_cp = valid_cp.clone();
    zero_gen_cp.generation = 0;
    assert!(matches!(
        zero_gen_cp.validate(&t, "prod"),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // 2. InMemoryDurableRevocationArchive bounds & error paths.
    assert_eq!(
        InMemoryDurableRevocationArchive::new("bad id").err(),
        Some(PatchError::InvalidField {
            field: "archive_id",
        })
    );
    let mem_arch = InMemoryDurableRevocationArchive::new("arch-1")?;
    assert!(matches!(
        mem_arch.commit_revocations(&t, "bad ch", None, &arts, &digs),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    assert!(matches!(
        mem_arch.commit_revocations(&t, "prod", Some(&valid_cp), &arts, &digs),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let committed_1 = mem_arch.commit_revocations(&t, "prod", None, &arts, &digs)?;
    assert_eq!(committed_1, valid_cp);
    // Passing None when gen 1 already exists fails closed.
    assert!(matches!(
        mem_arch.commit_revocations(&t, "prod", None, &arts, &digs),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // 3. Channel state observed_sequence_digests and restore_anchored bounds.
    let mut full_seq_map = BTreeMap::new();
    for seq in 1..=u64::try_from(MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS)? {
        full_seq_map.insert(seq, munio_crypto::digest::try_sha256(&seq.to_be_bytes())?);
    }
    let mut zero_seq_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    zero_seq_state.observed_sequence_digests.insert(0, dig1);
    assert_eq!(
        ReleaseChannel::restore(zero_seq_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    let mut oversized_seq_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    oversized_seq_state.observed_sequence_digests = full_seq_map.clone();
    oversized_seq_state
        .observed_sequence_digests
        .insert(999_999, dig2);
    assert_eq!(
        ReleaseChannel::restore(oversized_seq_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    // Full observed_sequence_digests map (4096 entries 1..=4096 at pinned floor 4096)
    // slides its window cleanly by evicting the oldest entry below the new floor 5_000.
    let mut full_seq_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    full_seq_state.pinned_snapshot_id = String::from("s-4096");
    full_seq_state.pinned_catalog_sequence = 4_096;
    full_seq_state.pinned_catalog_digest =
        Some(munio_crypto::digest::try_sha256(&4_096u64.to_be_bytes())?);
    full_seq_state.observed_sequence_digests = full_seq_map.clone();
    let full_seq_ch = ReleaseChannel::restore(full_seq_state.clone(), &t)?;
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("fault-inj", 0x44);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let mk_verified = |id: &str, seq: u64| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let art = sample_artifact(&format!("pkg-{id}"), "curl", "8.11.0", 1_000)?;
        let mut s = CatalogSnapshot {
            snapshot_id: String::from(id),
            tenant_id: t.clone(),
            catalog_sequence: seq,
            catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&s)?,
            &keys,
        )?;
        VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)
    };
    let snap_overflow_seq = mk_verified("snap-4097", 5_000)?;
    let mut full_seq_channels = BTreeMap::from([(String::from("prod"), full_seq_ch)]);
    assert_eq!(
        promote_channel_pointer(
            &mut full_seq_channels,
            "prod",
            &snap_overflow_seq,
            10_000,
            &[]
        ),
        Ok(vec![String::from("prod")])
    );
    let sliding_snap = full_seq_channels
        .get("prod")
        .ok_or_else(|| PatchError::ChannelNotFound {
            channel_id: String::from("prod"),
        })?
        .snapshot_state();
    assert_eq!(sliding_snap.observed_sequence_digests.len(), 4_096);
    assert!(!sliding_snap.observed_sequence_digests.contains_key(&1));
    assert_eq!(
        sliding_snap.observed_sequence_digests.get(&5_000),
        Some(&snap_overflow_seq.snapshot().catalog_digest)
    );
    // Stuffing future observed entries (> effective_sequence_floor) fails closed at restore time,
    // and the defense-in-depth sliding helper also rejects an unprunable full map.
    let mut unprunable_map = BTreeMap::new();
    for seq in 10_000..=14_095u64 {
        unprunable_map.insert(seq, dig1);
    }
    let mut unprunable_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    unprunable_state.observed_sequence_digests = unprunable_map.clone();
    assert_eq!(
        ReleaseChannel::restore(unprunable_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    let mut evicted_through = 0u64;
    assert_eq!(
        super::channel::record_sequence_digest_sliding(
            &mut unprunable_map,
            &mut evicted_through,
            5_000,
            Some(dig2),
            5_000
        ),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    // Restoring with pinned_catalog_sequence disagreeing with observed_sequence_digests fails.
    let mut equiv_restore_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    equiv_restore_state.pinned_snapshot_id = String::from("s-1");
    equiv_restore_state.pinned_catalog_sequence = 1;
    equiv_restore_state.pinned_catalog_digest = Some(dig1);
    equiv_restore_state
        .observed_sequence_digests
        .insert(1, dig2);
    assert_eq!(
        ReleaseChannel::restore(equiv_restore_state, &t),
        Err(PatchError::SequenceDigestEquivocation)
    );
    // Restoring with 4096 observed entries (< 5_000) + a new pinned sequence 5_000 slides
    // the window cleanly by evicting the oldest entry below the restored floor.
    let mut cap_restore_state = full_seq_state;
    cap_restore_state.pinned_snapshot_id = String::from("s-5000");
    cap_restore_state.pinned_catalog_sequence = 5_000;
    cap_restore_state.pinned_catalog_digest = Some(dig2);
    let restored_sliding = ReleaseChannel::restore(cap_restore_state, &t)?;
    assert_eq!(restored_sliding.observed_sequence_digests().len(), 4_096);
    assert!(
        !restored_sliding
            .observed_sequence_digests()
            .contains_key(&1)
    );
    assert_eq!(
        restored_sliding.observed_sequence_digests().get(&5_000),
        Some(&dig2)
    );
    // Restoring with 4096 observed entries all >= pinned sequence 5_000 fails capacity.
    let mut unprunable_restore_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    for seq in 10_000..=14_095u64 {
        unprunable_restore_state
            .observed_sequence_digests
            .insert(seq, dig1);
    }
    unprunable_restore_state.pinned_snapshot_id = String::from("s-5000");
    unprunable_restore_state.pinned_catalog_sequence = 5_000;
    unprunable_restore_state.pinned_catalog_digest = Some(dig2);
    assert_eq!(
        ReleaseChannel::restore(unprunable_restore_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    // Anchor with required_sequence_digests containing 0 fails InvalidField.
    let base_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    let bad_seq_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 0,
        min_sequence_floor_digest: None,
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::from([(0, dig1)]),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(base_state.clone(), &t, &bad_seq_anchor),
        Err(PatchError::InvalidField {
            field: "required_sequence_digests",
        })
    );
    // Anchor requiring a revocation archive checkpoint when restored state dropped it fails.
    let dropped_cp_anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 0,
        min_sequence_floor_digest: None,
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: Some(valid_cp.clone()),
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert!(matches!(
        ReleaseChannel::restore_anchored_with_archive(
            base_state,
            &t,
            &dropped_cp_anchor,
            Some(&mem_arch),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // Anchor monotonicity checks: archive_id change, tenant mismatch, channel mismatch, count regression.
    let mut pinned_state = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    pinned_state.revocation_archive_checkpoint = Some(valid_cp.clone());
    let mut other_arch_cp = valid_cp.clone();
    other_arch_cp.archive_id = String::from("arch-other");
    let other_arch_anchor = ChannelMonotonicAnchor {
        min_revocation_archive_checkpoint: Some(other_arch_cp),
        ..dropped_cp_anchor.clone()
    };
    assert!(matches!(
        ReleaseChannel::restore_anchored_with_archive(
            pinned_state.clone(),
            &t,
            &other_arch_anchor,
            Some(&mem_arch),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));
    let mut higher_count_gen1 = valid_cp.clone();
    higher_count_gen1.artifact_count = 5;
    let mut gen2_fewer_cp = valid_cp.clone();
    gen2_fewer_cp.generation = 2;
    gen2_fewer_cp.artifact_count = 1;
    let mut state_gen2_fewer = pinned_state.clone();
    state_gen2_fewer.revocation_archive_checkpoint = Some(gen2_fewer_cp);
    let anchor_higher_count = ChannelMonotonicAnchor {
        min_revocation_archive_checkpoint: Some(higher_count_gen1),
        ..dropped_cp_anchor
    };
    assert!(matches!(
        ReleaseChannel::restore_anchored_with_archive(
            state_gen2_fewer,
            &t,
            &anchor_higher_count,
            Some(&mem_arch),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    // 4. Fault-injection archive testing every failure branch of load_verified_archived_revocations
    //    and rotate_channel_revocation_epoch_with_archive.
    #[derive(Clone, Copy)]
    enum FaultMode {
        None,
        InvalidArchiveId,
        BadCommittedGeneration,
        LiveMissingAfterCommit,
        LiveMismatchAfterCommit,
        ExportMissingAfterCommit,
        ExportCheckpointMismatch,
        ExportIncompleteSubset,
        ExportExtraArtifactCount,
        ExportExtraDigestCount,
        ExportSubstitutedArtifact,
        ExportSubstitutedDigest,
        BadCommittedHistoryDigest,
        ExportCorruptedStateDigest,
        GenesisHistoryDigestMismatch,
        MonotonicSingleCountRegression,
    }
    struct FaultArchive {
        inner: InMemoryDurableRevocationArchive,
        mode: Mutex<FaultMode>,
    }
    impl FaultArchive {
        fn set(&self, mode: FaultMode) {
            if let Ok(mut g) = self.mode.lock() {
                *g = mode;
            }
        }
        fn get(&self) -> FaultMode {
            self.mode.lock().map_or(FaultMode::None, |g| *g)
        }
    }
    impl DurableRevocationArchive for FaultArchive {
        fn archive_id(&self) -> &str {
            if matches!(self.get(), FaultMode::InvalidArchiveId) {
                "bad id"
            } else {
                self.inner.archive_id()
            }
        }
        fn checkpoint(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            match self.get() {
                FaultMode::LiveMissingAfterCommit => Ok(None),
                FaultMode::LiveMismatchAfterCommit => {
                    let mut cp = self.inner.checkpoint(tenant_id, channel_id)?;
                    if let Some(ref mut c) = cp {
                        c.artifact_count = c.artifact_count.saturating_add(1);
                    }
                    Ok(cp)
                }
                FaultMode::BadCommittedHistoryDigest => {
                    let mut cp = self.inner.checkpoint(tenant_id, channel_id)?;
                    if let Some(ref mut c) = cp {
                        c.history_digest = Sha256Digest::from_bytes([0x77; 32]);
                    }
                    Ok(cp)
                }
                FaultMode::GenesisHistoryDigestMismatch => {
                    let mut cp = self.inner.checkpoint(tenant_id, channel_id)?;
                    if let Some(ref mut c) = cp {
                        c.history_digest = Sha256Digest::from_bytes([0x99; 32]);
                    }
                    Ok(cp)
                }
                FaultMode::MonotonicSingleCountRegression => {
                    let mut cp = self.inner.checkpoint(tenant_id, channel_id)?;
                    if let Some(ref mut c) = cp {
                        c.generation = c.generation.saturating_add(1);
                        c.artifact_count = c.artifact_count.saturating_sub(1);
                        c.digest_count = c.digest_count.saturating_add(1);
                    }
                    Ok(cp)
                }
                _ => self.inner.checkpoint(tenant_id, channel_id),
            }
        }
        fn commit_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            expected_previous: Option<&RevocationArchiveCheckpoint>,
            artifacts: &BTreeSet<String>,
            digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            let mut cp = self.inner.commit_revocations(
                tenant_id,
                channel_id,
                expected_previous,
                artifacts,
                digests,
            )?;
            match self.get() {
                FaultMode::BadCommittedGeneration => {
                    cp.generation = cp.generation.saturating_add(5)
                }
                FaultMode::BadCommittedHistoryDigest => {
                    cp.history_digest = Sha256Digest::from_bytes([0x77; 32]);
                }
                _ => {}
            }
            Ok(cp)
        }
        fn export_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            match self.get() {
                FaultMode::ExportMissingAfterCommit => Ok(None),
                FaultMode::ExportCheckpointMismatch => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.checkpoint.artifact_count = s.checkpoint.artifact_count.saturating_add(9);
                    }
                    Ok(snap)
                }
                FaultMode::ExportIncompleteSubset => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.revoked_artifacts.clear();
                    }
                    Ok(snap)
                }
                FaultMode::ExportExtraArtifactCount => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.revoked_artifacts.insert(String::from("extra-art-only"));
                    }
                    Ok(snap)
                }
                FaultMode::ExportExtraDigestCount => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.revoked_content_digests
                            .insert(Sha256Digest::from_bytes([0xee; 32]));
                    }
                    Ok(snap)
                }
                FaultMode::ExportSubstitutedArtifact => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap
                        && let Some(first) = s.revoked_artifacts.iter().next().cloned()
                    {
                        s.revoked_artifacts.remove(&first);
                        s.revoked_artifacts.insert(String::from("sub-art-only"));
                    }
                    Ok(snap)
                }
                FaultMode::ExportSubstitutedDigest => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap
                        && let Some(first) = s.revoked_content_digests.iter().next().copied()
                    {
                        s.revoked_content_digests.remove(&first);
                        s.revoked_content_digests
                            .insert(Sha256Digest::from_bytes([0xef; 32]));
                    }
                    Ok(snap)
                }
                FaultMode::BadCommittedHistoryDigest => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.checkpoint.history_digest = Sha256Digest::from_bytes([0x77; 32]);
                    }
                    Ok(snap)
                }
                FaultMode::ExportCorruptedStateDigest => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap
                        && let Some(first) = s.revoked_artifacts.iter().next().cloned()
                    {
                        s.revoked_artifacts.remove(&first);
                        s.revoked_artifacts.insert(String::from("tampered-art"));
                    }
                    Ok(snap)
                }
                FaultMode::GenesisHistoryDigestMismatch => {
                    let mut snap = self.inner.export_revocations(tenant_id, channel_id)?;
                    if let Some(ref mut s) = snap {
                        s.checkpoint.history_digest = Sha256Digest::from_bytes([0x99; 32]);
                    }
                    Ok(snap)
                }
                _ => self.inner.export_revocations(tenant_id, channel_id),
            }
        }
        fn export_revocations_at_generation(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            generation: u64,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            self.inner
                .export_revocations_at_generation(tenant_id, channel_id, generation)
        }
    }

    let snap_ok = mk_verified("snap-ok-1", 1)?;
    let empty_arts = BTreeSet::new();
    let empty_digs = BTreeSet::new();

    // Quarantined parent blocks child rotation.
    let mut parent_q = ReleaseChannel::new("parent-q", t.clone(), 0)?;
    parent_q.revocation_quarantined = true;
    let child_q = ReleaseChannel::new_child("child-q", &parent_q, 0)?;
    let mut q_map = BTreeMap::from([
        (String::from("parent-q"), parent_q),
        (String::from("child-q"), child_q),
    ]);
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut q_map,
            "child-q",
            &snap_ok,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&mem_arch),
        ),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("parent-q"),
        })
    );

    // Oversized retained working set fails closed even with durable archive.
    let mut over_arts = BTreeSet::new();
    for i in 0..=MAX_CHANNEL_REVOKED_ARTIFACTS {
        over_arts.insert(format!("over-art-{i}"));
    }
    let mut over_digs = BTreeSet::new();
    for i in 0..=MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
        over_digs.insert(munio_crypto::digest::try_sha256(
            format!("over-dig-{i}").as_bytes(),
        )?);
    }
    let mut ch_bounds = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut ch_bounds,
            "prod",
            &snap_ok,
            10_000,
            &[],
            &over_arts,
            &empty_digs,
            Some(&mem_arch),
        ),
        Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        })
    );
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut ch_bounds,
            "prod",
            &snap_ok,
            10_000,
            &[],
            &empty_arts,
            &over_digs,
            Some(&mem_arch),
        ),
        Err(PatchError::InvalidField {
            field: "revoked_content_digests",
        })
    );

    // Exact maximum working sets (MAX_CHANNEL_REVOKED_ARTIFACTS / MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
    // succeed during archive-backed rotation.
    let mut exact_arts = BTreeSet::new();
    for i in 0..MAX_CHANNEL_REVOKED_ARTIFACTS {
        exact_arts.insert(format!("exact-art-{i}"));
    }
    let mut exact_digs = BTreeSet::new();
    for i in 0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
        exact_digs.insert(munio_crypto::digest::try_sha256(
            format!("exact-dig-{i}").as_bytes(),
        )?);
    }
    let exact_arch = InMemoryDurableRevocationArchive::new("exact-cap-arch")?;
    let mut ch_exact = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut ch_exact,
            "prod",
            &snap_ok,
            10_000,
            &[],
            &exact_arts,
            &exact_digs,
            Some(&exact_arch),
        )?,
        vec![String::from("prod")]
    );

    // Fault modes during rotate_channel_revocation_epoch_with_archive with exact failure reasons.
    let dig_a = munio_crypto::digest::try_sha256(b"fault-digest-a")?;
    for (mode, expected_reason) in [
        (
            FaultMode::InvalidArchiveId,
            "durable revocation archive identifier is invalid",
        ),
        (
            FaultMode::BadCommittedGeneration,
            "committed revocation archive checkpoint identity or generation mismatch",
        ),
        (
            FaultMode::LiveMissingAfterCommit,
            "revocation archive checkpoint missing immediately after commit",
        ),
        (
            FaultMode::LiveMismatchAfterCommit,
            "live revocation archive checkpoint disagrees with committed checkpoint",
        ),
        (
            FaultMode::ExportMissingAfterCommit,
            "revocation archive export missing immediately after commit",
        ),
        (
            FaultMode::ExportCheckpointMismatch,
            "exported revocation snapshot checkpoint disagrees with expected checkpoint",
        ),
        (
            FaultMode::ExportIncompleteSubset,
            "exported revocation counts disagree with authenticated checkpoint",
        ),
        (
            FaultMode::ExportExtraArtifactCount,
            "exported revocation counts disagree with authenticated checkpoint",
        ),
        (
            FaultMode::ExportExtraDigestCount,
            "exported revocation counts disagree with authenticated checkpoint",
        ),
        (
            FaultMode::ExportSubstitutedArtifact,
            "exported revocation state digest disagrees with authenticated checkpoint",
        ),
        (
            FaultMode::ExportSubstitutedDigest,
            "exported revocation state digest disagrees with authenticated checkpoint",
        ),
        (
            FaultMode::BadCommittedHistoryDigest,
            "revocation archive history digest verification failed",
        ),
    ] {
        let fault = FaultArchive {
            inner: InMemoryDurableRevocationArchive::new("fault-arch")?,
            mode: Mutex::new(mode),
        };
        let mut ch_fault = BTreeMap::from([(
            String::from("prod"),
            ReleaseChannel::new("prod", t.clone(), 0)?,
        )]);
        if let Some(ch) = ch_fault.get_mut("prod") {
            ch.revoked_artifacts.insert(String::from("art-1"));
            ch.revoked_content_digests.insert(dig_a);
        }
        assert_eq!(
            rotate_channel_revocation_epoch_with_archive(
                &mut ch_fault,
                "prod",
                &snap_ok,
                10_000,
                &[],
                &empty_arts,
                &empty_digs,
                Some(&fault),
            ),
            Err(PatchError::RevocationArchiveFailed {
                reason: expected_reason,
            })
        );
    }

    // Fault modes during load_verified_archived_revocations (exact reason assertions)
    // plus valid forward checkpoint advancement (gen 1 -> gen 2 with higher counts).
    let fault_read = FaultArchive {
        inner: InMemoryDurableRevocationArchive::new("fault-read")?,
        mode: Mutex::new(FaultMode::None),
    };
    let mut ch_read = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    if let Some(ch) = ch_read.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("art-1"));
        ch.revoked_content_digests.insert(dig_a);
    }
    let _ = rotate_channel_revocation_epoch_with_archive(
        &mut ch_read,
        "prod",
        &snap_ok,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&fault_read),
    )?;
    let snap_ok_2 = mk_verified("snap-ok-2", 2)?;
    for (mode, expected_reason) in [
        (
            FaultMode::ExportCheckpointMismatch,
            "exported revocation snapshot checkpoint disagrees with expected checkpoint",
        ),
        (
            FaultMode::ExportExtraArtifactCount,
            "exported revocation counts disagree with authenticated checkpoint",
        ),
        (
            FaultMode::ExportExtraDigestCount,
            "exported revocation counts disagree with authenticated checkpoint",
        ),
        (
            FaultMode::ExportCorruptedStateDigest,
            "exported revocation state digest disagrees with authenticated checkpoint",
        ),
        (
            FaultMode::GenesisHistoryDigestMismatch,
            "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        ),
        (
            FaultMode::MonotonicSingleCountRegression,
            "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        ),
    ] {
        fault_read.set(mode);
        assert_eq!(
            promote_channel_pointer_with_archive(
                &mut ch_read,
                "prod",
                &snap_ok_2,
                10_000,
                &[],
                Some(&fault_read),
            ),
            Err(PatchError::RevocationArchiveFailed {
                reason: expected_reason,
            })
        );
    }
    // During rotation reconciliation, monotonicity checks distinguish unchanged-generation
    // mutation from forward-generation entry-count regression.
    for (mode, expected_reason) in [
        (
            FaultMode::GenesisHistoryDigestMismatch,
            "revocation archive checkpoint mutated at unchanged generation",
        ),
        (
            FaultMode::MonotonicSingleCountRegression,
            "revocation archive checkpoint entry count regressed",
        ),
    ] {
        fault_read.set(mode);
        assert_eq!(
            rotate_channel_revocation_epoch_with_archive(
                &mut ch_read,
                "prod",
                &snap_ok_2,
                10_000,
                &[],
                &empty_arts,
                &empty_digs,
                Some(&fault_read),
            ),
            Err(PatchError::RevocationArchiveFailed {
                reason: expected_reason,
            })
        );
    }

    // Unpinned forward advancement in the archive (generation 1 -> 2) while the channel still
    // pins generation 1 MUST be rejected fail-closed on normal promotion (preventing a dishonest
    // archive from substituting revoked entries while bumping generation). Retrying
    // rotate_channel_revocation_epoch_with_archive reconciles the interrupted rotation
    // idempotently and re-pins generation 2, after which normal promotion succeeds.
    fault_read.set(FaultMode::None);
    let pinned_gen1 = ch_read
        .get("prod")
        .and_then(|c| c.revocation_archive_checkpoint.clone())
        .ok_or(PatchError::RevocationArchiveFailed {
            reason: "expected pinned gen1 checkpoint",
        })?;
    let dig_b = munio_crypto::digest::try_sha256(b"fault-digest-b")?;
    let cp_gen2 = fault_read.inner.commit_revocations(
        &t,
        "prod",
        Some(&pinned_gen1),
        &BTreeSet::from([String::from("art-1"), String::from("art-2")]),
        &BTreeSet::from([dig_a, dig_b]),
    )?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut ch_read,
            "prod",
            &snap_ok_2,
            10_000,
            &[],
            Some(&fault_read),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        })
    );
    let reconciled = rotate_channel_revocation_epoch_with_archive(
        &mut ch_read,
        "prod",
        &snap_ok_2,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&fault_read),
    )?;
    assert_eq!(reconciled, vec![String::from("prod")]);
    assert_eq!(ch_read.get("prod").map(|c| c.revocation_epoch()), Some(2));
    assert_eq!(
        ch_read
            .get("prod")
            .and_then(|c| c.revocation_archive_checkpoint()),
        Some(&cp_gen2)
    );
    let snap_ok_3 = mk_verified("snap-ok-3", 3)?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut ch_read,
            "prod",
            &snap_ok_3,
            10_000,
            &[],
            Some(&fault_read),
        )?,
        vec![String::from("prod")]
    );
    Ok(())
}

#[test]
fn dishonest_archive_generation_bump_and_interrupted_rotation_reconciliation()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("dishonest-arch", 0x67);
    let bundle_keys = signer_keys("dishonest-arch-bundle", 0x68);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let bundle_signer = PrincipalId::parse("svc:bundle-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mk_snap_raw = |id: &str,
                       seq: u64,
                       art_id: &str,
                       dig: Sha256Digest|
     -> Result<CatalogSnapshot, PatchError> {
        let mut art = sample_artifact(art_id, "curl", "8.11.0", 1_000)?;
        art.content_digest = dig;
        let mut s = CatalogSnapshot {
            snapshot_id: String::from(id),
            tenant_id: t.clone(),
            catalog_sequence: seq,
            catalog_digest: munio_crypto::digest::try_sha256(b"placeholder")?,
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        Ok(s)
    };
    let mk_verified = |id: &str,
                       seq: u64,
                       art_id: &str,
                       dig: Sha256Digest|
     -> Result<VerifiedCatalogSnapshot, PatchError> {
        let s = mk_snap_raw(id, seq, art_id, dig)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&s)?,
            &keys,
        )?;
        VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)
    };

    // Custom archive that can forge a generation bump substituting a previously revoked artifact
    // with higher counts and valid state/history digests.
    struct DishonestArchive {
        archive_id: String,
        inner: InMemoryDurableRevocationArchive,
        forged_override: std::sync::Mutex<Option<RevocationArchiveSnapshot>>,
        commit_calls: std::sync::atomic::AtomicUsize,
    }
    impl DurableRevocationArchive for DishonestArchive {
        fn archive_id(&self) -> &str {
            &self.archive_id
        }
        fn checkpoint(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            let guard =
                self.forged_override
                    .lock()
                    .map_err(|_| PatchError::RevocationArchiveFailed {
                        reason: "dishonest archive lock poisoned",
                    })?;
            if let Some(snap) = guard.as_ref() {
                return Ok(Some(snap.checkpoint.clone()));
            }
            drop(guard);
            self.inner.checkpoint(tenant_id, channel_id)
        }
        fn export_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            let guard =
                self.forged_override
                    .lock()
                    .map_err(|_| PatchError::RevocationArchiveFailed {
                        reason: "dishonest archive lock poisoned",
                    })?;
            if let Some(snap) = guard.as_ref() {
                return Ok(Some(snap.clone()));
            }
            drop(guard);
            self.inner.export_revocations(tenant_id, channel_id)
        }
        fn export_revocations_at_generation(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            generation: u64,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            self.inner
                .export_revocations_at_generation(tenant_id, channel_id, generation)
        }
        fn commit_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            previous_checkpoint: Option<&RevocationArchiveCheckpoint>,
            revoked_artifacts: &BTreeSet<String>,
            revoked_content_digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            self.commit_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.commit_revocations(
                tenant_id,
                channel_id,
                previous_checkpoint,
                revoked_artifacts,
                revoked_content_digests,
            )
        }
    }

    let dig_rev1 = munio_crypto::digest::try_sha256(b"revoked-payload-1")?;
    let dig_clean = munio_crypto::digest::try_sha256(b"clean-payload")?;
    let dig_decoy1 = munio_crypto::digest::try_sha256(b"decoy-payload-1")?;
    let dig_decoy2 = munio_crypto::digest::try_sha256(b"decoy-payload-2")?;

    let arch = DishonestArchive {
        archive_id: String::from("dishonest-arch"),
        inner: InMemoryDurableRevocationArchive::new("dishonest-arch")?,
        forged_override: std::sync::Mutex::new(None),
        commit_calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    if let Some(ch) = channels.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("pkg-rev-1"));
        ch.revoked_content_digests.insert(dig_rev1);
    }
    let snap1 = mk_verified("snap-1", 1, "pkg-clean-1", dig_clean)?;
    let empty_arts = BTreeSet::new();
    let empty_digs = BTreeSet::new();
    let _ = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap1,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&arch),
    )?;
    let pinned_gen1 = channels
        .get("prod")
        .and_then(|c| c.revocation_archive_checkpoint().cloned())
        .ok_or(PatchError::RevocationArchiveFailed {
            reason: "expected pinned gen1",
        })?;

    // Dishonest archive bumps gen 1 -> gen 2 substituting pkg-rev-1 with decoy-1 & decoy-2.
    let forged_arts = BTreeSet::from([String::from("decoy-1"), String::from("decoy-2")]);
    let forged_digs = BTreeSet::from([dig_decoy1, dig_decoy2]);
    let forged_state_digest =
        compute_revocation_archive_state_digest(&t, "prod", &forged_arts, &forged_digs)?;
    let forged_history_digest = compute_revocation_archive_history_digest(
        "dishonest-arch",
        &t,
        "prod",
        2,
        Some(pinned_gen1.history_digest),
        2,
        2,
        forged_state_digest,
    )?;
    let forged_cp = RevocationArchiveCheckpoint {
        archive_id: String::from("dishonest-arch"),
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        generation: 2,
        artifact_count: 2,
        digest_count: 2,
        state_digest: forged_state_digest,
        history_digest: forged_history_digest,
    };
    if let Ok(mut guard) = arch.forged_override.lock() {
        *guard = Some(RevocationArchiveSnapshot {
            checkpoint: forged_cp,
            revoked_artifacts: forged_arts,
            revoked_content_digests: forged_digs,
        });
    }

    // Ordinary promotion, eligibility evaluation, and offline bundle import all reject the
    // unpinned gen 1 -> gen 2 archive divergence fail-closed.
    let snap_reintroduced = mk_verified("snap-2", 2, "pkg-rev-1", dig_rev1)?;
    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "prod",
            &snap_reintroduced,
            10_000,
            &[],
            Some(&arch),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        })
    );
    let ep = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("site:a"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let elig_ctx = PatchEligibilityContext {
        rules: &[],
        waivers: &[],
        decisions: &[],
        now_secs: 10_000,
    };
    assert_eq!(
        evaluate_patch_eligibility_with_archive(
            &snap1,
            &channels,
            "prod",
            &ep,
            "pkg-clean-1",
            &elig_ctx,
            Some(&arch as &dyn DurableRevocationArchive),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        })
    );
    let raw_s2 = mk_snap_raw("snap-2", 2, "pkg-clean-2", dig_clean)?;
    let s2_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&raw_s2)?,
        &keys,
    )?;
    let b2_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "prod",
            &raw_s2.snapshot_id,
            raw_s2.catalog_sequence,
            raw_s2.expires_at_secs,
            &raw_s2.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let bundle2 = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: raw_s2.catalog_sequence,
        expires_at_secs: raw_s2.expires_at_secs,
        declared_catalog_digest: raw_s2.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: b2_env,
        snapshot_envelope: s2_env,
        snapshot: raw_s2,
    };
    let import_ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &auth_bundle,
        authorized_catalog_signers: &auth,
        crypto: &crypto,
        now_secs: 10_000,
        waivers: &[],
    };
    assert_eq!(
        import_offline_catalog_bundle_with_archive(
            &t,
            &channels,
            "prod",
            bundle2,
            &import_ctx,
            Some(&arch),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        })
    );

    // Clear forged override; test interrupted genesis rotation (None -> gen 1) reconciliation.
    if let Ok(mut guard) = arch.forged_override.lock() {
        *guard = None;
    }
    let mut gen_channels = BTreeMap::from([(
        String::from("genesis-ch"),
        ReleaseChannel::new("genesis-ch", t.clone(), 0)?,
    )]);
    if let Some(ch) = gen_channels.get_mut("genesis-ch") {
        ch.revoked_artifacts.insert(String::from("pkg-gen-rev"));
        ch.revoked_content_digests.insert(dig_rev1);
    }
    // Simulate interrupted genesis commit: archive persisted gen 1, channel still has None.
    let gen1_cp = arch.inner.commit_revocations(
        &t,
        "genesis-ch",
        None,
        &BTreeSet::from([String::from("pkg-gen-rev")]),
        &BTreeSet::from([dig_rev1]),
    )?;
    let commits_before = arch.commit_calls.load(std::sync::atomic::Ordering::SeqCst);
    // Snapshot attempting to re-introduce the reconciled revoked artifact MUST fail closed.
    let snap_rev_attempt = mk_verified("snap-gen-rev", 1, "pkg-gen-rev", dig_clean)?;
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut gen_channels,
            "genesis-ch",
            &snap_rev_attempt,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&arch),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-gen-rev"),
        })
    );
    // Clean snapshot reconciles genesis-ch idempotently WITHOUT calling commit_revocations again.
    let snap_gen_clean = mk_verified("snap-gen-clean", 1, "pkg-gen-ok", dig_clean)?;
    let _ = rotate_channel_revocation_epoch_with_archive(
        &mut gen_channels,
        "genesis-ch",
        &snap_gen_clean,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&arch),
    )?;
    assert_eq!(
        arch.commit_calls.load(std::sync::atomic::Ordering::SeqCst),
        commits_before
    );
    assert_eq!(
        gen_channels
            .get("genesis-ch")
            .and_then(|c| c.revocation_archive_checkpoint()),
        Some(&gen1_cp)
    );
    assert_eq!(
        gen_channels.get("genesis-ch").map(|c| c.revocation_epoch()),
        Some(1)
    );

    // Non-genesis archive checkpoint (gen 2) on an unpinned channel MUST fail closed.
    let mut unpinned_gen2_channels = BTreeMap::from([(
        String::from("unpinned-bad"),
        ReleaseChannel::new("unpinned-bad", t.clone(), 0)?,
    )]);
    let cp_u1 = arch.inner.commit_revocations(
        &t,
        "unpinned-bad",
        None,
        &BTreeSet::from([String::from("a1")]),
        &empty_digs,
    )?;
    let _cp_u2 = arch.inner.commit_revocations(
        &t,
        "unpinned-bad",
        Some(&cp_u1),
        &BTreeSet::from([String::from("a1"), String::from("a2")]),
        &empty_digs,
    )?;
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut unpinned_gen2_channels,
            "unpinned-bad",
            &snap_gen_clean,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&arch),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "unpinned channel cannot reconcile non-genesis revocation archive checkpoint",
        })
    );

    // Chained interrupted rotation (gen 1 -> gen 2) reconciles idempotently, rejects snapshots
    // reintroducing newly archived revocations, and rejects broken history chain or multi-step jumps.
    if let Some(ch) = channels.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("pkg-rev-2"));
        ch.revoked_content_digests.insert(dig_decoy1);
    }
    let cp_prod_gen2 = arch.inner.commit_revocations(
        &t,
        "prod",
        Some(&pinned_gen1),
        &BTreeSet::from([String::from("pkg-rev-1"), String::from("pkg-rev-2")]),
        &BTreeSet::from([dig_rev1, dig_decoy1]),
    )?;
    let commits_before_gen2 = arch.commit_calls.load(std::sync::atomic::Ordering::SeqCst);
    let snap_reintro_2 = mk_verified("snap-reintro-2", 2, "pkg-rev-2", dig_clean)?;
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut channels,
            "prod",
            &snap_reintro_2,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&arch),
        ),
        Err(PatchError::ArtifactRevoked {
            artifact_id: String::from("pkg-rev-2"),
        })
    );
    // Multi-step jump (gen 1 -> gen 3) cannot reconcile.
    let mut channels_jump = channels.clone();
    {
        let jump_arch = InMemoryDurableRevocationArchive::new("dishonest-arch")?;
        let j1 = jump_arch.commit_revocations(
            &t,
            "prod",
            None,
            &BTreeSet::from([String::from("pkg-rev-1")]),
            &BTreeSet::from([dig_rev1]),
        )?;
        let j2 = jump_arch.commit_revocations(
            &t,
            "prod",
            Some(&j1),
            &BTreeSet::from([String::from("pkg-rev-1"), String::from("pkg-rev-2")]),
            &BTreeSet::from([dig_rev1, dig_decoy1]),
        )?;
        let _j3 = jump_arch.commit_revocations(
            &t,
            "prod",
            Some(&j2),
            &BTreeSet::from([
                String::from("pkg-rev-1"),
                String::from("pkg-rev-2"),
                String::from("pkg-rev-3"),
            ]),
            &BTreeSet::from([dig_rev1, dig_decoy1, dig_decoy2]),
        )?;
        let snap_clean_2 = mk_verified("snap-clean-2", 2, "pkg-clean-2", dig_clean)?;
        assert_eq!(
            rotate_channel_revocation_epoch_with_archive(
                &mut channels_jump,
                "prod",
                &snap_clean_2,
                10_000,
                &[],
                &empty_arts,
                &empty_digs,
                Some(&jump_arch),
            ),
            Err(PatchError::RevocationArchiveFailed {
                reason: "live revocation archive checkpoint cannot be reconciled with channel pinned checkpoint",
            })
        );
    }
    let snap_clean_2 = mk_verified("snap-clean-2", 2, "pkg-clean-2", dig_clean)?;
    let _ = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap_clean_2,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&arch),
    )?;
    assert_eq!(
        arch.commit_calls.load(std::sync::atomic::Ordering::SeqCst),
        commits_before_gen2
    );
    assert_eq!(
        channels
            .get("prod")
            .and_then(|c| c.revocation_archive_checkpoint()),
        Some(&cp_prod_gen2)
    );
    Ok(())
}

#[test]
fn observed_sequence_sliding_window_supports_unbounded_promotions_and_anchored_restore()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("sliding-win", 0x69);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];

    let staging = ReleaseChannel::new("staging", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &staging, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("staging"), staging),
        (String::from("prod"), prod),
    ]);

    let mut seq1_digest = Sha256Digest::from_bytes([0u8; 32]);
    let mut seq10_digest = Sha256Digest::from_bytes([0u8; 32]);
    let mut seq_last_digest = Sha256Digest::from_bytes([0u8; 32]);

    for seq in 1..=4_100u64 {
        let art = sample_artifact("pkg-rolling", "curl", "8.11.0", 1_000)?;
        let mut s = CatalogSnapshot {
            snapshot_id: format!("snap-{seq}"),
            tenant_id: t.clone(),
            catalog_sequence: seq,
            catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        if seq == 1 {
            seq1_digest = s.catalog_digest;
        } else if seq == 10 {
            seq10_digest = s.catalog_digest;
        } else if seq == 4_100 {
            seq_last_digest = s.catalog_digest;
        }
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&s)?,
            &keys,
        )?;
        let verified = VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)?;
        let _ = promote_channel_pointer(&mut channels, "staging", &verified, 10_000, &[])?;
    }

    let staging_state = channels
        .get("staging")
        .ok_or_else(|| PatchError::ChannelNotFound {
            channel_id: String::from("staging"),
        })?
        .snapshot_state();
    assert_eq!(staging_state.pinned_catalog_sequence, 4_100);
    assert_eq!(staging_state.observed_sequence_digests.len(), 4_096);
    assert!(!staging_state.observed_sequence_digests.contains_key(&1));
    assert!(!staging_state.observed_sequence_digests.contains_key(&4));
    assert!(staging_state.observed_sequence_digests.contains_key(&5));
    assert_eq!(
        staging_state.observed_sequence_digests.get(&4_100),
        Some(&seq_last_digest)
    );

    let prod_state = channels
        .get("prod")
        .ok_or_else(|| PatchError::ChannelNotFound {
            channel_id: String::from("prod"),
        })?
        .snapshot_state();
    assert_eq!(prod_state.inherited_sequence_floor, 4_100);
    assert_eq!(prod_state.observed_sequence_digests.len(), 4_096);

    // Anchored restore fails closed on missing historical sequences unless the external anchor
    // explicitly authorizes eviction via `trusted_evicted_below_sequence`.
    let anchor_without_eviction_bound = ChannelMonotonicAnchor {
        min_sequence_floor: 4_100,
        min_sequence_floor_digest: Some(seq_last_digest),
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::from([(1, seq1_digest), (10, seq10_digest)]),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_without_eviction_bound),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Zero trusted_evicted_below_sequence is structurally invalid.
    let anchor_zero_eviction = ChannelMonotonicAnchor {
        trusted_evicted_below_sequence: Some(0),
        ..anchor_without_eviction_bound.clone()
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_zero_eviction),
        Err(PatchError::InvalidField {
            field: "trusted_evicted_below_sequence",
        })
    );

    // Exclusive boundary: trusted_evicted_below_sequence == Some(1) does NOT excuse seq 1.
    let anchor_exact_boundary = ChannelMonotonicAnchor {
        trusted_evicted_below_sequence: Some(1),
        ..anchor_without_eviction_bound.clone()
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_exact_boundary),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Anchored restore accepts evicted historical sequences when trusted_evicted_below_sequence
    // is at or below min_retained_seq (5), and rejects an eviction watermark that exceeds
    // min_retained_seq (e.g. 6 > 5) so anchors cannot excuse interior gaps.
    let anchor_below_min = ChannelMonotonicAnchor {
        trusted_evicted_below_sequence: Some(4),
        ..anchor_without_eviction_bound.clone()
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_below_min)?
            .pinned_catalog_sequence(),
        4_100
    );

    let anchor_above_min = ChannelMonotonicAnchor {
        trusted_evicted_below_sequence: Some(6),
        ..anchor_without_eviction_bound.clone()
    };
    assert_eq!(
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_above_min),
        Err(PatchError::SequenceDigestEquivocation)
    );

    let anchor_with_evicted = ChannelMonotonicAnchor {
        trusted_evicted_below_sequence: Some(5),
        ..anchor_without_eviction_bound
    };
    let restored =
        ReleaseChannel::restore_anchored(staging_state.clone(), &t, &anchor_with_evicted)?;
    assert_eq!(restored.pinned_catalog_sequence(), 4_100);

    // Stuffing observed_sequence_digests with fabricated future sequences (> effective_floor)
    // is rejected unconditionally by ReleaseChannel::restore.
    for future_seq in [4_101_u64, 4_102_u64] {
        let mut future_stuffed = staging_state.clone();
        future_stuffed.observed_sequence_digests.remove(&5);
        future_stuffed
            .observed_sequence_digests
            .insert(future_seq, seq_last_digest);
        assert_eq!(
            ReleaseChannel::restore(future_stuffed, &t),
            Err(PatchError::InvalidField {
                field: "observed_sequence_digests",
            })
        );
    }

    // Deleting an interior retained entry (10) while retaining a non-zero eviction watermark fails
    // structural restore, and clearing the eviction watermark still fails closed with equivocation.
    let mut hole_state = staging_state.clone();
    hole_state.observed_sequence_digests.remove(&10);
    assert_eq!(
        ReleaseChannel::restore_anchored(hole_state.clone(), &t, &anchor_with_evicted),
        Err(PatchError::InvalidField {
            field: "observed_sequence_evicted_through",
        })
    );
    hole_state.observed_sequence_evicted_through = 0;
    assert_eq!(
        ReleaseChannel::restore_anchored(hole_state, &t, &anchor_with_evicted),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Non-full map missing a required sequence < floor (seq 1) MUST still fail closed whether or
    // not the eviction watermark is stripped.
    let mut non_full_state = staging_state;
    non_full_state.observed_sequence_digests.remove(&5);
    assert_eq!(
        ReleaseChannel::restore_anchored(non_full_state.clone(), &t, &anchor_with_evicted),
        Err(PatchError::InvalidField {
            field: "observed_sequence_evicted_through",
        })
    );
    non_full_state.observed_sequence_evicted_through = 0;
    assert_eq!(
        ReleaseChannel::restore_anchored(non_full_state, &t, &anchor_with_evicted),
        Err(PatchError::SequenceDigestEquivocation)
    );
    Ok(())
}

#[test]
fn offline_bundle_verifies_signatures_before_quarantine_and_rejects_cross_domain_envelopes()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let cat_keys = signer_keys("dom-cat", 0x10);
    let bun_keys = signer_keys("dom-bun", 0x20);
    let w_keys_a = signer_keys("dom-wa", 0x30);
    let w_keys_b = signer_keys("dom-wb", 0x40);
    let dnp_keys = signer_keys("dom-dnp", 0x50);
    let forged_keys = signer_keys("dom-forged", 0x60);

    let cat_signer = principal("dom-cat-signer")?;
    let bun_signer = principal("dom-bun-signer")?;
    let approver_a = principal("dom-approver-a")?;
    let approver_b = principal("dom-approver-b")?;
    let dnp_owner = principal("dom-dnp-owner")?;

    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bun = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bun_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bun_keys,
    }];
    let auth_w = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_a,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &w_keys_b,
        },
    ];
    let auth_dnp = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &dnp_owner,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &dnp_keys,
    }];

    let art = sample_artifact("pkg-dom-1", "curl", "8.11.0", 1_000)?;
    let mut snap = CatalogSnapshot {
        snapshot_id: String::from("snap-dom-1"),
        tenant_id: t.clone(),
        catalog_sequence: 1,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: 1_000,
        expires_at_secs: 100_000,
        signer_id: cat_signer.clone(),
        metadata_source: String::from("mirror"),
        artifacts: BTreeMap::from([(art.artifact_id.clone(), art.clone())]),
    };
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let snap_payload = encode_catalog_snapshot_payload(&snap)?;
    let valid_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        snap_payload.clone(),
        &cat_keys,
    )?;
    let bun_payload = encode_offline_bundle_payload(
        &t,
        "prod",
        &snap.snapshot_id,
        snap.catalog_sequence,
        snap.expires_at_secs,
        &snap.catalog_digest,
        &bun_signer,
    )?;
    let valid_bun_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        bun_payload.clone(),
        &bun_keys,
    )?;

    // 1. Quarantined channel + missing channel: forged bundle MUST fail at signature
    // verification BEFORE revealing ChannelRevocationQuarantined or ChannelNotFound.
    let mut quarantined_ch = ReleaseChannel::new("prod", t.clone(), 0)?;
    quarantined_ch.revocation_quarantined = true;
    let channels = BTreeMap::from([(String::from("prod"), quarantined_ch)]);
    let import_ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &auth_bun,
        authorized_catalog_signers: &auth_cat,
        crypto: &crypto,
        now_secs: 10_000,
        waivers: &[],
    };
    let forged_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bun_signer.clone(),
        bundle_envelope: sign_envelope(
            SignatureDomain::PatchOfflineBundle,
            bun_payload.clone(),
            &forged_keys,
        )?,
        snapshot_envelope: valid_snap_env.clone(),
        snapshot: snap.clone(),
    };
    assert!(matches!(
        import_offline_catalog_bundle(&t, &channels, "prod", forged_bundle.clone(), &import_ctx),
        Err(PatchError::CryptoPolicy(_))
    ));
    let mut forged_missing = forged_bundle;
    forged_missing.target_channel_id = String::from("nonexistent");
    assert!(matches!(
        import_offline_catalog_bundle(&t, &channels, "nonexistent", forged_missing, &import_ctx),
        Err(PatchError::UnverifiedCatalogSignature | PatchError::CryptoPolicy(_))
    ));
    // Validly signed bundle targeting quarantined channel returns ChannelRevocationQuarantined.
    let valid_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("prod"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bun_signer.clone(),
        bundle_envelope: valid_bun_env,
        snapshot_envelope: valid_snap_env,
        snapshot: snap.clone(),
    };
    assert_eq!(
        import_offline_catalog_bundle(&t, &channels, "prod", valid_bundle.clone(), &import_ctx),
        Err(PatchError::ChannelRevocationQuarantined {
            channel_id: String::from("prod"),
        })
    );

    // 2. Cross-domain signature isolation: legacy domains and sibling patch domains fail closed.
    for wrong_domain in [
        SignatureDomain::ContentManifest,
        SignatureDomain::PatchOfflineBundle,
    ] {
        let wrong_env = sign_envelope(wrong_domain, snap_payload.clone(), &cat_keys)?;
        assert!(matches!(
            VerifiedCatalogSnapshot::verify(snap.clone(), &wrong_env, &auth_cat, &crypto),
            Err(PatchError::CryptoPolicy(_))
        ));
    }
    let clean_channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    for wrong_domain in [
        SignatureDomain::ContentManifest,
        SignatureDomain::PatchCatalogSnapshot,
    ] {
        let mut wrong_bundle = valid_bundle.clone();
        wrong_bundle.bundle_envelope = sign_envelope(wrong_domain, bun_payload.clone(), &bun_keys)?;
        assert!(matches!(
            import_offline_catalog_bundle(&t, &clean_channels, "prod", wrong_bundle, &import_ctx),
            Err(PatchError::CryptoPolicy(_))
        ));
    }
    let waiver = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: snap.snapshot_id.clone(),
        catalog_digest: snap.catalog_digest,
        artifact_id: art.artifact_id.clone(),
        content_digest: art.content_digest,
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("domain isolation check"),
        issued_at_secs: 5_000,
        expires_at_secs: 15_000,
    };
    let w_payload = encode_emergency_waiver_payload(&waiver)?;
    let valid_wa = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload.clone(),
        &w_keys_a,
    )?;
    let valid_wb = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload.clone(),
        &w_keys_b,
    )?;
    for wrong_domain in [
        SignatureDomain::TenantAuthorization,
        SignatureDomain::PatchDecisionNotToPatch,
    ] {
        let bad_wa = sign_envelope(wrong_domain, w_payload.clone(), &w_keys_a)?;
        let bad_wb = sign_envelope(wrong_domain, w_payload.clone(), &w_keys_b)?;
        assert!(matches!(
            VerifiedEmergencyAgeWaiver::verify(
                waiver.clone(),
                &bad_wa,
                &valid_wb,
                &auth_w,
                &crypto
            ),
            Err(PatchError::CryptoPolicy(_))
        ));
        assert!(matches!(
            VerifiedEmergencyAgeWaiver::verify(
                waiver.clone(),
                &valid_wa,
                &bad_wb,
                &auth_w,
                &crypto
            ),
            Err(PatchError::CryptoPolicy(_))
        ));
    }
    let dnp = DecisionNotToPatch {
        decision_id: String::from("dnp-dom-1"),
        tenant_id: t.clone(),
        artifact_id: art.artifact_id,
        content_digest: art.content_digest,
        target_scope: String::from("site:a"),
        owner: dnp_owner.clone(),
        justification: String::from("domain isolation check"),
        compensating_controls: String::from("waf"),
        issued_at_secs: 5_000,
        expires_at_secs: 15_000,
    };
    let dnp_payload = encode_decision_not_to_patch_payload(&dnp)?;
    for wrong_domain in [
        SignatureDomain::TenantAuthorization,
        SignatureDomain::PatchEmergencyAgeWaiver,
    ] {
        let bad_dnp = sign_envelope(wrong_domain, dnp_payload.clone(), &dnp_keys)?;
        assert!(matches!(
            VerifiedDecisionNotToPatch::verify(dnp.clone(), &bad_dnp, &auth_dnp, &crypto),
            Err(PatchError::CryptoPolicy(_))
        ));
    }

    // ReleaseChannel::restore rejects unquarantined state when EITHER pending quarantine set
    // is independently non-empty.
    let mut only_pending_artifact = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    only_pending_artifact
        .pending_quarantined_artifacts
        .insert(String::from("pkg-pending"));
    only_pending_artifact.revocation_quarantined = false;
    assert_eq!(
        ReleaseChannel::restore(only_pending_artifact, &t),
        Err(PatchError::InvalidField {
            field: "revocation_quarantined",
        })
    );

    let mut only_pending_digest = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    only_pending_digest
        .pending_quarantined_digests
        .insert(Sha256Digest::from_bytes([0x66; 32]));
    only_pending_digest.revocation_quarantined = false;
    assert_eq!(
        ReleaseChannel::restore(only_pending_digest, &t),
        Err(PatchError::InvalidField {
            field: "revocation_quarantined",
        })
    );
    Ok(())
}

#[test]
fn sliding_digest_window_preserves_floor_and_rotation_checks_digest_subset_independently()
-> Result<(), Box<dyn std::error::Error>> {
    let t = tenant();
    let verifier = DeterministicPatchVerifier;
    let keys = signer_keys("rot-sub", 0x71);
    let crypto = test_crypto_context(&verifier);
    let signer = PrincipalId::parse("svc:catalog-publisher")?;
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &keys,
    }];

    // 1. Sliding window must NOT evict oldest_seq == effective_floor when full.
    let mut full_at_floor = ReleaseChannel::new("prod", t.clone(), 0)?.snapshot_state();
    let floor_seq = 5_000u64;
    let mut digests = BTreeMap::new();
    for offset in 0..u64::try_from(MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS)? {
        let seq = floor_seq + offset;
        digests.insert(seq, munio_crypto::digest::try_sha256(&seq.to_le_bytes())?);
    }
    full_at_floor.inherited_sequence_floor = floor_seq;
    full_at_floor.inherited_sequence_floor_digest = digests.get(&floor_seq).copied();
    full_at_floor.pinned_catalog_sequence = floor_seq - 1;
    full_at_floor.pinned_catalog_digest =
        Some(munio_crypto::digest::try_sha256(b"below-floor-untracked")?);
    full_at_floor.pinned_snapshot_id = String::from("snap-4999");
    full_at_floor.observed_sequence_digests = digests;
    assert_eq!(
        ReleaseChannel::restore(full_at_floor, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );

    // 2. Both reconciled and fresh-commit archive verification reject snapshots that cover
    //    ALL revoked artifacts while omitting a required revoked content digest.
    let dig_rev1 = munio_crypto::digest::try_sha256(b"rot-sub-rev-digest-1")?;
    let dig_decoy = munio_crypto::digest::try_sha256(b"rot-sub-decoy-digest")?;
    let dig_clean = munio_crypto::digest::try_sha256(b"rot-sub-clean-digest")?;

    let mk_verified = |id: &str, seq: u64| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let mut art = sample_artifact("pkg-clean", "curl", "8.11.0", 1_000)?;
        art.content_digest = dig_clean;
        let mut s = CatalogSnapshot {
            snapshot_id: String::from(id),
            tenant_id: t.clone(),
            catalog_sequence: seq,
            catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
            created_at_secs: 1_000,
            expires_at_secs: 100_000,
            signer_id: signer.clone(),
            metadata_source: String::from("mirror"),
            artifacts: BTreeMap::from([(art.artifact_id.clone(), art)]),
        };
        s.catalog_digest = compute_catalog_snapshot_digest(&s)?;
        let env = sign_envelope(
            SignatureDomain::PatchCatalogSnapshot,
            encode_catalog_snapshot_payload(&s)?,
            &keys,
        )?;
        VerifiedCatalogSnapshot::verify(s, &env, &auth, &crypto)
    };

    struct DigestDroppingArchive {
        archive_id: String,
        inner: InMemoryDurableRevocationArchive,
        override_snapshot: std::sync::Mutex<Option<RevocationArchiveSnapshot>>,
        drop_digest_on_commit: bool,
        decoy_digest: Sha256Digest,
    }
    impl DurableRevocationArchive for DigestDroppingArchive {
        fn archive_id(&self) -> &str {
            &self.archive_id
        }
        fn checkpoint(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            if let Ok(guard) = self.override_snapshot.lock()
                && let Some(snap) = guard.as_ref()
            {
                return Ok(Some(snap.checkpoint.clone()));
            }
            self.inner.checkpoint(tenant_id, channel_id)
        }
        fn export_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            if let Ok(guard) = self.override_snapshot.lock()
                && let Some(snap) = guard.as_ref()
            {
                return Ok(Some(snap.clone()));
            }
            self.inner.export_revocations(tenant_id, channel_id)
        }
        fn export_revocations_at_generation(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            generation: u64,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            self.inner
                .export_revocations_at_generation(tenant_id, channel_id, generation)
        }
        fn commit_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            previous_checkpoint: Option<&RevocationArchiveCheckpoint>,
            revoked_artifacts: &BTreeSet<String>,
            revoked_content_digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            if self.drop_digest_on_commit {
                let substituted_digests = BTreeSet::from([self.decoy_digest]);
                return self.inner.commit_revocations(
                    tenant_id,
                    channel_id,
                    previous_checkpoint,
                    revoked_artifacts,
                    &substituted_digests,
                );
            }
            self.inner.commit_revocations(
                tenant_id,
                channel_id,
                previous_checkpoint,
                revoked_artifacts,
                revoked_content_digests,
            )
        }
    }

    let snap1 = mk_verified("snap-sub-1", 1)?;
    let snap2 = mk_verified("snap-sub-2", 2)?;
    let empty_arts = BTreeSet::new();
    let empty_digs = BTreeSet::new();

    // 2a. Fresh commit whose export covers all artifacts but omits the revoked digest.
    let drop_commit_arch = DigestDroppingArchive {
        archive_id: String::from("drop-commit-arch"),
        inner: InMemoryDurableRevocationArchive::new("drop-commit-arch")?,
        override_snapshot: std::sync::Mutex::new(None),
        drop_digest_on_commit: true,
        decoy_digest: dig_decoy,
    };
    let mut ch_commit = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    if let Some(ch) = ch_commit.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("pkg-rev-1"));
        ch.revoked_content_digests.insert(dig_rev1);
    }
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut ch_commit,
            "prod",
            &snap1,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&drop_commit_arch),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive export does not prove complete historical coverage",
        })
    );

    // 2b. Reconciled interrupted rotation whose archive covers all artifacts (pkg-rev-1)
    //     while dropping the required revoked digest (dig_rev1).
    let recon_arch = DigestDroppingArchive {
        archive_id: String::from("drop-recon-arch"),
        inner: InMemoryDurableRevocationArchive::new("drop-recon-arch")?,
        override_snapshot: std::sync::Mutex::new(None),
        drop_digest_on_commit: false,
        decoy_digest: dig_decoy,
    };
    let mut ch_recon = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 0)?,
    )]);
    if let Some(ch) = ch_recon.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("pkg-rev-1"));
        ch.revoked_content_digests.insert(dig_rev1);
    }
    let _ = rotate_channel_revocation_epoch_with_archive(
        &mut ch_recon,
        "prod",
        &snap1,
        10_000,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&recon_arch),
    )?;
    let pinned_gen1 = ch_recon
        .get("prod")
        .and_then(|c| c.revocation_archive_checkpoint().cloned())
        .ok_or(PatchError::RevocationArchiveFailed {
            reason: "expected pinned gen1 checkpoint",
        })?;
    let dig_rev2 = munio_crypto::digest::try_sha256(b"rot-sub-rev-digest-2")?;
    if let Some(ch) = ch_recon.get_mut("prod") {
        ch.revoked_artifacts.insert(String::from("pkg-rev-2"));
        ch.revoked_content_digests.insert(dig_rev2);
    }
    let recon_arts = BTreeSet::from([String::from("pkg-rev-1"), String::from("pkg-rev-2")]);
    let recon_digs = BTreeSet::from([
        dig_decoy,
        munio_crypto::digest::try_sha256(b"rot-sub-decoy-2")?,
    ]);
    let recon_state =
        compute_revocation_archive_state_digest(&t, "prod", &recon_arts, &recon_digs)?;
    let recon_hist = compute_revocation_archive_history_digest(
        "drop-recon-arch",
        &t,
        "prod",
        2,
        Some(pinned_gen1.history_digest),
        2,
        2,
        recon_state,
    )?;
    if let Ok(mut guard) = recon_arch.override_snapshot.lock() {
        *guard = Some(RevocationArchiveSnapshot {
            checkpoint: RevocationArchiveCheckpoint {
                archive_id: String::from("drop-recon-arch"),
                tenant_id: t.clone(),
                channel_id: String::from("prod"),
                generation: 2,
                artifact_count: 2,
                digest_count: 2,
                state_digest: recon_state,
                history_digest: recon_hist,
            },
            revoked_artifacts: recon_arts,
            revoked_content_digests: recon_digs,
        });
    }
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut ch_recon,
            "prod",
            &snap2,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            Some(&recon_arch),
        ),
        Err(PatchError::RevocationArchiveFailed {
            reason: "interrupted revocation archive checkpoint does not cover all required revocations",
        })
    );
    Ok(())
}

#[test]
fn import_offline_catalog_bundle_rejects_channel_mismatch_before_channel_lookup_or_archive_reads()
-> Result<(), PatchError> {
    struct AlwaysFailingArchive;
    impl DurableRevocationArchive for AlwaysFailingArchive {
        fn archive_id(&self) -> &str {
            "failing-archive"
        }

        fn checkpoint(
            &self,
            _tenant_id: &TenantId,
            _channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            Err(PatchError::RevocationArchiveFailed {
                reason: "archive must not be consulted when bundle target channel mismatches",
            })
        }

        fn export_revocations(
            &self,
            _tenant_id: &TenantId,
            _channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            Err(PatchError::RevocationArchiveFailed {
                reason: "archive must not be consulted when bundle target channel mismatches",
            })
        }

        fn commit_revocations(
            &self,
            _tenant_id: &TenantId,
            _channel_id: &str,
            _expected_previous: Option<&RevocationArchiveCheckpoint>,
            _revoked_artifacts: &BTreeSet<String>,
            _revoked_content_digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            Err(PatchError::RevocationArchiveFailed {
                reason: "archive must not be consulted when bundle target channel mismatches",
            })
        }
    }

    let t = tenant();
    let cat_signer = principal("svc:catalog-signer")?;
    let bundle_signer = principal("svc:offline-bundle-signer")?;
    let cat_keys = signer_keys("cat", 0x41);
    let bundle_keys = signer_keys("bundle", 0x42);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let auth_bundle = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let mut snap = build_snapshot(vec![sample_artifact(
        "pkg-off-prec",
        "openssl",
        "1.0.0",
        5_000,
    )?])?;
    snap.snapshot_id = String::from("snap-off-prec");
    snap.catalog_sequence = 1;
    snap.expires_at_secs = 20_000;
    snap.signer_id = cat_signer.clone();
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &cat_keys,
    )?;
    let bundle_env = sign_envelope(
        SignatureDomain::PatchOfflineBundle,
        encode_offline_bundle_payload(
            &t,
            "canary",
            &snap.snapshot_id,
            snap.catalog_sequence,
            snap.expires_at_secs,
            &snap.catalog_digest,
            &bundle_signer,
        )?,
        &bundle_keys,
    )?;
    let canary_bundle = OfflineCatalogBundle {
        target_channel_id: String::from("canary"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env,
        snapshot: snap,
    };

    let ctx = OfflineBundleImportContext {
        authorized_bundle_signers: &auth_bundle,
        authorized_catalog_signers: &auth_cat,
        crypto: &crypto,
        now_secs: 10_000,
        waivers: &[],
    };

    // 1. Missing target channel in map -> still reports OfflineBundleChannelMismatch.
    let empty_channels = BTreeMap::new();
    assert_eq!(
        import_offline_catalog_bundle_with_archive(
            &t,
            &empty_channels,
            "prod",
            canary_bundle.clone(),
            &ctx,
            Some(&AlwaysFailingArchive),
        ),
        Err(PatchError::OfflineBundleChannelMismatch {
            bundle_channel_id: String::from("canary"),
            target_channel_id: String::from("prod"),
        })
    );

    // 2. Quarantined target channel with failing durable archive -> still reports
    //    OfflineBundleChannelMismatch without probing archive or exposing quarantine status.
    let mut prod_ch = ReleaseChannel::new("prod", t.clone(), 0)?;
    prod_ch.revocation_quarantined = true;
    let prod_channels = BTreeMap::from([(String::from("prod"), prod_ch)]);
    assert_eq!(
        import_offline_catalog_bundle_with_archive(
            &t,
            &prod_channels,
            "prod",
            canary_bundle.clone(),
            &ctx,
            Some(&AlwaysFailingArchive),
        ),
        Err(PatchError::OfflineBundleChannelMismatch {
            bundle_channel_id: String::from("canary"),
            target_channel_id: String::from("prod"),
        })
    );

    // 3. Forged bundle signature still fails authentication before channel mismatch is reported.
    let mut forged = canary_bundle;
    forged.bundle_envelope.components[0].signature[0] ^= 0xFF;
    assert!(matches!(
        import_offline_catalog_bundle_with_archive(
            &t,
            &empty_channels,
            "prod",
            forged,
            &ctx,
            Some(&AlwaysFailingArchive),
        ),
        Err(PatchError::CryptoPolicy(_))
    ));
    Ok(())
}

#[test]
fn observed_sequence_digests_preparation_is_atomic_at_exact_window_capacity()
-> Result<(), PatchError> {
    let t = tenant();
    let cat_signer = principal("svc:catalog-signer")?;
    let cat_keys = signer_keys("cat", 0x61);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];

    // Build a parent -> child hierarchy where child already has MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS
    // distinct sequence entries all at or above the candidate promotion sequence (seq 2), so
    // promoting parent to seq 2 must fail closed atomically without mutating parent or child.
    let parent = ReleaseChannel::new("canary", t.clone(), 0)?;
    let mut child = ReleaseChannel::new("prod", t.clone(), 0)?;
    child.parent_channel_id = Some(String::from("canary"));
    for offset in 0..MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS {
        let seq = 100 + u64::try_from(offset).unwrap_or(0);
        let dig = munio_crypto::digest::try_sha256(&seq.to_be_bytes())?;
        child.observed_sequence_digests.insert(seq, dig);
    }
    let mut channels = BTreeMap::from([
        (String::from("canary"), parent),
        (String::from("prod"), child),
    ]);
    let snapshot_before = channels.clone();

    let mut snap_raw = build_snapshot(vec![sample_artifact(
        "pkg-cap-2",
        "openssl",
        "1.0.0",
        5_000,
    )?])?;
    snap_raw.snapshot_id = String::from("snap-cap-2");
    snap_raw.catalog_sequence = 2;
    snap_raw.expires_at_secs = 20_000;
    snap_raw.signer_id = cat_signer.clone();
    snap_raw.catalog_digest = compute_catalog_snapshot_digest(&snap_raw)?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap_raw)?,
        &cat_keys,
    )?;
    let verified_snap = VerifiedCatalogSnapshot::verify(snap_raw, &snap_env, &auth_cat, &crypto)?;

    assert_eq!(
        promote_channel_pointer_with_archive(
            &mut channels,
            "canary",
            &verified_snap,
            10_000,
            &[],
            None,
        ),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    assert_eq!(channels, snapshot_before);

    let empty_arts = BTreeSet::new();
    let empty_digs = BTreeSet::new();
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut channels,
            "canary",
            &verified_snap,
            10_000,
            &[],
            &empty_arts,
            &empty_digs,
            None,
        ),
        Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        })
    );
    assert_eq!(channels, snapshot_before);

    // Replace the highest entry with an older entry strictly below seq 2 (seq 1): sliding eviction
    // drops seq 1 and both parent and child commit seq 2 cleanly at exact capacity.
    if let Some(child_ch) = channels.get_mut("prod") {
        let _ = child_ch.observed_sequence_digests.pop_last();
        child_ch
            .observed_sequence_digests
            .insert(1, munio_crypto::digest::try_sha256(b"older-seq-1")?);
    }
    let affected = promote_channel_pointer_with_archive(
        &mut channels,
        "canary",
        &verified_snap,
        10_000,
        &[],
        None,
    )?;
    assert_eq!(affected, vec![String::from("canary"), String::from("prod")]);
    if let Some(child_ch) = channels.get("prod") {
        assert_eq!(
            child_ch.observed_sequence_digests.len(),
            MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS
        );
        assert!(!child_ch.observed_sequence_digests.contains_key(&1));
        assert_eq!(
            child_ch.observed_sequence_digests.get(&2),
            Some(&verified_snap.snapshot().catalog_digest)
        );
        assert_eq!(child_ch.observed_sequence_evicted_through, 1);
    }
    Ok(())
}

#[test]
fn anchored_restore_enforces_independent_child_own_pinned_catalog_monotonicity()
-> Result<(), PatchError> {
    let t = tenant();
    let mk_verified = |id: &str, seq: u64| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let mut snap = build_snapshot(vec![sample_artifact(
            &format!("pkg-{seq}"),
            "openssl",
            &format!("1.0.{seq}"),
            1_000,
        )?])?;
        snap.snapshot_id = String::from(id);
        snap.catalog_sequence = seq;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        verify_snapshot(snap)
    };

    let snap2 = mk_verified("snap-2", 2)?;
    let snap5 = mk_verified("snap-5", 5)?;
    let snap10 = mk_verified("snap-10", 10)?;

    let canary = ReleaseChannel::new("canary", t.clone(), 0)?;
    let prod = ReleaseChannel::new_child("prod", &canary, 0)?;
    let mut channels = BTreeMap::from([
        (String::from("canary"), canary),
        (String::from("prod"), prod),
    ]);

    promote_channel_pointer(&mut channels, "canary", &snap2, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap2, 10_000, &[])?;
    let mut channels_before_prod5 = channels.clone();
    promote_channel_pointer(&mut channels_before_prod5, "canary", &snap10, 10_000, &[])?;
    let prod_at_2 = channels_before_prod5["prod"].snapshot_state();
    assert_eq!(prod_at_2.pinned_catalog_sequence, 2);
    assert_eq!(prod_at_2.inherited_sequence_floor, 10);

    promote_channel_pointer(&mut channels, "canary", &snap5, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "prod", &snap5, 10_000, &[])?;
    promote_channel_pointer(&mut channels, "canary", &snap10, 10_000, &[])?;
    let prod_at_5 = channels["prod"].snapshot_state();
    assert_eq!(prod_at_5.pinned_catalog_sequence, 5);
    assert_eq!(prod_at_5.inherited_sequence_floor, 10);

    let anchor_at_5 = ChannelMonotonicAnchor {
        min_sequence_floor: 10,
        min_sequence_floor_digest: Some(snap10.snapshot().catalog_digest),
        min_own_catalog_sequence: 5,
        min_own_catalog_digest: Some(snap5.snapshot().catalog_digest),
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: None,
        require_revocation_quarantined: false,
    };

    // Current state at own sequence 5 restores cleanly.
    assert!(ReleaseChannel::restore_anchored(prod_at_5.clone(), &t, &anchor_at_5).is_ok());

    // Replaying older child state (own sequence 2, inherited floor still 10) must fail closed!
    assert_eq!(
        ReleaseChannel::restore_anchored(prod_at_2, &t, &anchor_at_5),
        Err(PatchError::CatalogSequenceRollback {
            current_sequence: 5,
            candidate_sequence: 2,
        })
    );

    // Equivocating digest at own sequence 5 must fail closed!
    let mut wrong_own_anchor = anchor_at_5.clone();
    wrong_own_anchor.min_own_catalog_digest =
        Some(munio_crypto::digest::try_sha256(b"wrong-own-5")?);
    assert_eq!(
        ReleaseChannel::restore_anchored(prod_at_5.clone(), &t, &wrong_own_anchor),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // Anchor with own sequence 0 + non-None digest fails closed with InvalidField; optional digest
    // with non-zero own sequence succeeds; own sequence > min_sequence_floor fails closed.
    let mut zero_with_digest = anchor_at_5.clone();
    zero_with_digest.min_own_catalog_sequence = 0;
    assert_eq!(
        ReleaseChannel::restore_anchored(prod_at_5.clone(), &t, &zero_with_digest),
        Err(PatchError::InvalidField {
            field: "min_own_catalog_digest",
        })
    );
    let mut optional_digest = anchor_at_5.clone();
    optional_digest.min_own_catalog_digest = None;
    assert!(ReleaseChannel::restore_anchored(prod_at_5.clone(), &t, &optional_digest).is_ok());
    let mut exceeding_floor = anchor_at_5.clone();
    exceeding_floor.min_own_catalog_sequence = 11;
    exceeding_floor.min_own_catalog_digest = Some(munio_crypto::digest::try_sha256(b"seq-11")?);
    assert_eq!(
        ReleaseChannel::restore_anchored(prod_at_5.clone(), &t, &exceeding_floor),
        Err(PatchError::InvalidField {
            field: "min_own_catalog_sequence",
        })
    );
    let mut equal_floor_mismatch = anchor_at_5;
    equal_floor_mismatch.min_own_catalog_sequence = 10;
    equal_floor_mismatch.min_own_catalog_digest = Some(snap5.snapshot().catalog_digest);
    assert_eq!(
        ReleaseChannel::restore_anchored(prod_at_5, &t, &equal_floor_mismatch),
        Err(PatchError::SequenceDigestEquivocation)
    );
    Ok(())
}

#[test]
fn interrupted_rotation_reconciliation_rejects_omitted_archive_only_revocations()
-> Result<(), PatchError> {
    let t = tenant();
    let mk_verified = |id: &str, seq: u64| -> Result<VerifiedCatalogSnapshot, PatchError> {
        let mut snap = build_snapshot(vec![sample_artifact(
            &format!("pkg-{seq}"),
            "openssl",
            &format!("1.0.{seq}"),
            1_000,
        )?])?;
        snap.snapshot_id = String::from(id);
        snap.catalog_sequence = seq;
        snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
        verify_snapshot(snap)
    };

    struct MutatedNextGenArchive {
        archive_id: String,
        inner: InMemoryDurableRevocationArchive,
        override_latest: std::sync::Mutex<Option<RevocationArchiveSnapshot>>,
        hide_history: std::sync::Mutex<bool>,
    }
    impl DurableRevocationArchive for MutatedNextGenArchive {
        fn archive_id(&self) -> &str {
            &self.archive_id
        }
        fn checkpoint(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
            if let Ok(guard) = self.override_latest.lock()
                && let Some(snap) = guard.as_ref()
            {
                return Ok(Some(snap.checkpoint.clone()));
            }
            self.inner.checkpoint(tenant_id, channel_id)
        }
        fn commit_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            expected_previous: Option<&RevocationArchiveCheckpoint>,
            artifacts: &BTreeSet<String>,
            content_digests: &BTreeSet<Sha256Digest>,
        ) -> Result<RevocationArchiveCheckpoint, PatchError> {
            self.inner.commit_revocations(
                tenant_id,
                channel_id,
                expected_previous,
                artifacts,
                content_digests,
            )
        }
        fn export_revocations(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            if let Ok(guard) = self.override_latest.lock()
                && let Some(snap) = guard.as_ref()
            {
                return Ok(Some(snap.clone()));
            }
            self.inner.export_revocations(tenant_id, channel_id)
        }
        fn export_revocations_at_generation(
            &self,
            tenant_id: &TenantId,
            channel_id: &str,
            generation: u64,
        ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
            if self.hide_history.lock().is_ok_and(|g| *g) {
                return Ok(None);
            }
            self.inner
                .export_revocations_at_generation(tenant_id, channel_id, generation)
        }
    }

    let archive = MutatedNextGenArchive {
        archive_id: String::from("rot-subset-arch"),
        inner: InMemoryDurableRevocationArchive::new("rot-subset-arch")?,
        override_latest: std::sync::Mutex::new(None),
        hide_history: std::sync::Mutex::new(false),
    };

    let dig_hist = munio_crypto::digest::try_sha256(b"hist-only-revoked")?;
    let dig_ret = munio_crypto::digest::try_sha256(b"retained-revoked")?;
    let dig_decoy = munio_crypto::digest::try_sha256(b"decoy-substitution")?;

    // Seed channel with both a historical-only revocation and a retained revocation, then rotate
    // once so gen 1 in the archive holds BOTH while local channel only retains `art-retained`.
    let mut ch = ReleaseChannel::new("prod", t.clone(), 0)?;
    ch.revoked_artifacts.insert(String::from("art-hist-only"));
    ch.revoked_artifacts.insert(String::from("art-retained"));
    ch.revoked_content_digests.insert(dig_hist);
    ch.revoked_content_digests.insert(dig_ret);
    let mut channels = BTreeMap::from([(String::from("prod"), ch)]);

    let snap1 = mk_verified("snap-1", 1)?;
    let snap2 = mk_verified("snap-2", 2)?;
    let retained_arts = BTreeSet::from([String::from("art-retained")]);
    let retained_digs = BTreeSet::from([dig_ret]);

    rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap1,
        10_000,
        &[],
        &retained_arts,
        &retained_digs,
        Some(&archive),
    )?;
    let cp_gen1 = channels["prod"]
        .revocation_archive_checkpoint()
        .cloned()
        .ok_or(PatchError::RevocationArchiveFailed {
            reason: "expected generation 1 checkpoint",
        })?;
    assert_eq!(cp_gen1.generation, 1);

    // Simulate two separate dishonest/corrupted generation 2 commits that preserve counts (2
    // artifacts, 2 digests) and retain local `art-retained`/`dig_ret`, omitting ONLY the
    // archive-only artifact in the first case and ONLY the archive-only digest in the second.
    let all_gen1_arts =
        BTreeSet::from([String::from("art-hist-only"), String::from("art-retained")]);
    let all_gen1_digs = BTreeSet::from([dig_hist, dig_ret]);
    let forged_arts = BTreeSet::from([String::from("art-retained"), String::from("art-decoy")]);
    let forged_digs = BTreeSet::from([dig_ret, dig_decoy]);
    for (cand_arts, cand_digs) in [(forged_arts, all_gen1_digs), (all_gen1_arts, forged_digs)] {
        let forged_state_digest =
            compute_revocation_archive_state_digest(&t, "prod", &cand_arts, &cand_digs)?;
        let forged_history_digest = compute_revocation_archive_history_digest(
            "rot-subset-arch",
            &t,
            "prod",
            2,
            Some(cp_gen1.history_digest),
            2,
            2,
            forged_state_digest,
        )?;
        let forged_gen2 = RevocationArchiveSnapshot {
            checkpoint: RevocationArchiveCheckpoint {
                archive_id: String::from("rot-subset-arch"),
                tenant_id: t.clone(),
                channel_id: String::from("prod"),
                generation: 2,
                artifact_count: 2,
                digest_count: 2,
                state_digest: forged_state_digest,
                history_digest: forged_history_digest,
            },
            revoked_artifacts: cand_arts,
            revoked_content_digests: cand_digs,
        };
        if let Ok(mut guard) = archive.override_latest.lock() {
            *guard = Some(forged_gen2);
        }

        // Interrupted-rotation reconciliation must compare against generation 1 and reject any
        // omitted archive-only artifact or digest fail-closed.
        assert!(matches!(
            rotate_channel_revocation_epoch_with_archive(
                &mut channels,
                "prod",
                &snap2,
                10_000,
                &[],
                &retained_arts,
                &retained_digs,
                Some(&archive),
            ),
            Err(PatchError::RevocationArchiveFailed { .. })
        ));
    }

    // If the archive genuinely committed a valid gen-2 superset (including both `art-hist-only`
    // and `art-retained`) before a local crash, hiding historical gen-1 fails closed while
    // exposing gen-1 reconciles cleanly.
    if let Ok(mut guard) = archive.override_latest.lock() {
        *guard = None;
    }
    let valid_gen2_arts = BTreeSet::from([
        String::from("art-hist-only"),
        String::from("art-retained"),
        String::from("art-extra"),
    ]);
    let valid_gen2_digs = BTreeSet::from([dig_hist, dig_ret]);
    let _cp_gen2 = archive.inner.commit_revocations(
        &t,
        "prod",
        Some(&cp_gen1),
        &valid_gen2_arts,
        &valid_gen2_digs,
    )?;

    if let Ok(mut guard) = archive.hide_history.lock() {
        *guard = true;
    }
    assert!(matches!(
        rotate_channel_revocation_epoch_with_archive(
            &mut channels,
            "prod",
            &snap2,
            10_000,
            &[],
            &retained_arts,
            &retained_digs,
            Some(&archive),
        ),
        Err(PatchError::RevocationArchiveFailed { .. })
    ));

    if let Ok(mut guard) = archive.hide_history.lock() {
        *guard = false;
    }
    rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &snap2,
        10_000,
        &[],
        &retained_arts,
        &retained_digs,
        Some(&archive),
    )?;
    assert_eq!(
        channels["prod"]
            .revocation_archive_checkpoint()
            .map(|cp| cp.generation),
        Some(2)
    );
    Ok(())
}

#[test]
fn observed_sequence_eviction_watermark_blocks_evicted_sequence_equivocation()
-> Result<(), PatchError> {
    let t = tenant();
    let mk_verified =
        |id: &str, seq: u64, ver: &str| -> Result<VerifiedCatalogSnapshot, PatchError> {
            let mut snap = build_snapshot(vec![sample_artifact("pkg-a", "openssl", ver, 1_000)?])?;
            snap.snapshot_id = String::from(id);
            snap.catalog_sequence = seq;
            snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
            verify_snapshot(snap)
        };

    // Channel A has advanced past 4_096 observed sequences, retaining a real verified binding at
    // sequence 2 so sibling matching-digest vs conflict checks use exact verified digests.
    let snap2_matching = mk_verified("snap-2", 2, "1.0.2")?;
    let mut ch_a = ReleaseChannel::new("root-a", t.clone(), 0)?;
    for seq in 1..=4_096u64 {
        let dig = if seq == 2 {
            snap2_matching.snapshot().catalog_digest
        } else {
            munio_crypto::digest::try_sha256(format!("seq-{seq}").as_bytes())?
        };
        ch_a.observed_sequence_digests.insert(seq, dig);
    }
    ch_a.pinned_snapshot_id = String::from("snap-4096");
    ch_a.pinned_catalog_sequence = 4_096;
    ch_a.pinned_catalog_digest = ch_a.observed_sequence_digests.get(&4_096).copied();

    let ch_b = ReleaseChannel::new("root-b", t.clone(), 0)?;
    let mut channels = BTreeMap::from([
        (String::from("root-a"), ch_a),
        (String::from("root-b"), ch_b),
    ]);

    // Fresh channel reports 0 evicted sequences prior to any bounded eviction.
    assert_eq!(channels["root-b"].observed_sequence_evicted_through(), 0);

    // Promoting root-a to sequence 4_097 evicts sequence 1 and advances its eviction watermark.
    let snap4097 = mk_verified("snap-4097", 4_097, "1.0.4097")?;
    promote_channel_pointer(&mut channels, "root-a", &snap4097, 10_000, &[])?;
    assert_eq!(channels["root-a"].observed_sequence_evicted_through(), 1);
    assert!(
        !channels["root-a"]
            .observed_sequence_digests()
            .contains_key(&1)
    );

    // Attempting to promote sibling root-b to evicted sequence 1 (no channel retains a binding
    // for sequence 1 and root-a already evicted sequence 1 from its bounded map) must fail closed
    // with SequenceHistoryEvicted rather than conflating history expiry with proven equivocation.
    let snap1_equiv = mk_verified("snap-1-equiv", 1, "9.9.9-equiv")?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "root-b", &snap1_equiv, 10_000, &[]),
        Err(PatchError::SequenceHistoryEvicted {
            candidate_sequence: 1,
            evicted_through: 1,
        })
    );

    // Promoting root-b to a non-evicted sequence conflicting with root-a's observed digest fails
    // with SequenceDigestEquivocation.
    let snap2_conflict = mk_verified("snap-2-conflict", 2, "2.0.0-bad")?;
    assert_eq!(
        promote_channel_pointer(&mut channels, "root-b", &snap2_conflict, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );

    // A matching digest still retained by another channel in the tenant (even at a sequence <=
    // another channel's eviction watermark once sequence 2 is evicted from root-a) must still be
    // accepted, while a conflicting digest against that retained binding reports equivocation.
    promote_channel_pointer(&mut channels, "root-b", &snap2_matching, 10_000, &[])?;

    // A second overflow promotion advances root-a's eviction watermark to 2, while root-b still
    // retains the verified binding for sequence 2.
    let snap4098 = mk_verified("snap-4098", 4_098, "1.0.4098")?;
    promote_channel_pointer(&mut channels, "root-a", &snap4098, 10_000, &[])?;
    assert_eq!(channels["root-a"].observed_sequence_evicted_through(), 2);

    channels.insert(
        String::from("root-c"),
        ReleaseChannel::new("root-c", t.clone(), 0)?,
    );
    // Conflicting digest at sequence 2 (still retained by root-b) reports SequenceDigestEquivocation.
    assert_eq!(
        promote_channel_pointer(&mut channels, "root-c", &snap2_conflict, 10_000, &[]),
        Err(PatchError::SequenceDigestEquivocation)
    );
    // Matching digest at sequence 2 (still retained by root-b despite root-a's eviction watermark 2)
    // succeeds cleanly.
    promote_channel_pointer(&mut channels, "root-c", &snap2_matching, 10_000, &[])?;
    assert_eq!(channels["root-c"].pinned_catalog_sequence(), 2);

    // Restore rejects forged observed_sequence_evicted_through >= minimum retained key or >=
    // effective_sequence_floor.
    let mut bad_wm_state = channels["root-a"].snapshot_state();
    bad_wm_state.observed_sequence_evicted_through = 3;
    assert_eq!(
        ReleaseChannel::restore(bad_wm_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_evicted_through",
        })
    );
    let mut bad_zero_state = ReleaseChannel::new("fresh", t.clone(), 0)?.snapshot_state();
    bad_zero_state.observed_sequence_evicted_through = 1;
    assert_eq!(
        ReleaseChannel::restore(bad_zero_state, &t),
        Err(PatchError::InvalidField {
            field: "observed_sequence_evicted_through",
        })
    );
    Ok(())
}

#[test]
fn descendant_revocation_overflow_quarantines_child_without_blocking_parent_promotion_or_rotation()
-> Result<(), PatchError> {
    let t = tenant();
    let now = 50_000_i64;
    let mk_revoked_art = |id: &str, seed: u8| ArtifactEntry {
        artifact_id: id.to_owned(),
        name: String::from("openssl"),
        version: String::from("1.0.0"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Critical,
        content_digest: Sha256Digest::from_bytes([seed; 32]),
        published_at_secs: 1_000,
        release_age_policy_secs: 0,
        requires_reboot: false,
        applicable_os_families: BTreeSet::from([String::from("linux")]),
        dependencies: Vec::new(),
        supersedes: Vec::new(),
        revoked: true,
    };

    // 1. Child has 1 slot left in both primary sets; parent promotes a snapshot with 2 new
    //    revoked artifacts/digests -> 1 enters primary, 1 spills into pending quarantine, child is
    //    quarantined, and parent promotion succeeds cleanly.
    let near_full_arts: BTreeSet<String> = (0..(MAX_CHANNEL_REVOKED_ARTIFACTS - 1))
        .map(|i| format!("child-art-{i:04}"))
        .collect();
    let near_full_digs: BTreeSet<Sha256Digest> = (0..(MAX_CHANNEL_REVOKED_CONTENT_DIGESTS - 1))
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(i as u32).to_be_bytes());
            b[4] = 0x51;
            Sha256Digest::from_bytes(b)
        })
        .collect();
    let parent_ch = ReleaseChannel::new("parent", t.clone(), 0)?;
    let child_state = ReleaseChannelState {
        channel_id: String::from("child"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: Some(String::from("parent")),
        revoked_artifacts: near_full_arts,
        revoked_content_digests: near_full_digs,
        pending_quarantined_artifacts: BTreeSet::new(),
        pending_quarantined_digests: BTreeSet::new(),
        revocation_epoch: 0,
        revocation_quarantined: false,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut channels = BTreeMap::from([
        (String::from("parent"), parent_ch),
        (
            String::from("child"),
            ReleaseChannel::restore(child_state, &t)?,
        ),
    ]);

    let mut snap1 = build_snapshot(vec![
        mk_revoked_art("parent-rev-a", 0xA1),
        mk_revoked_art("parent-rev-b", 0xA2),
    ])?;
    snap1.snapshot_id = String::from("snap-parent-1");
    snap1.catalog_sequence = 1;
    snap1.catalog_digest = compute_catalog_snapshot_digest(&snap1)?;
    let verified1 = verify_snapshot(snap1)?;

    let updated = promote_channel_pointer(&mut channels, "parent", &verified1, now, &[])?;
    assert_eq!(updated, vec![String::from("child"), String::from("parent")]);
    assert!(
        channels["parent"]
            .revoked_artifacts()
            .contains("parent-rev-a")
    );
    assert!(
        channels["parent"]
            .revoked_artifacts()
            .contains("parent-rev-b")
    );
    assert!(channels["child"].is_revocation_quarantined());
    assert_eq!(
        channels["child"].revoked_artifacts().len(),
        MAX_CHANNEL_REVOKED_ARTIFACTS
    );
    assert_eq!(
        channels["child"].revoked_content_digests().len(),
        MAX_CHANNEL_REVOKED_CONTENT_DIGESTS
    );
    assert_eq!(channels["child"].pending_quarantined_artifacts().len(), 1);
    assert_eq!(channels["child"].pending_quarantined_digests().len(), 1);

    // 2. When child's pending quarantine buffers are ALSO completely full, BOTH parent
    //    promotion and parent revocation-epoch rotation MUST fail closed atomically before
    //    mutating the parent, any descendant, or the durable revocation archive (no silent
    //    revocation drops).
    let full_arts: BTreeSet<String> = (0..MAX_CHANNEL_REVOKED_ARTIFACTS)
        .map(|i| format!("full-art-{i:04}"))
        .collect();
    let full_pending_arts: BTreeSet<String> = (0..MAX_PENDING_QUARANTINE_REVOCATIONS)
        .map(|i| format!("pend-art-{i:04}"))
        .collect();
    let full_digs: BTreeSet<Sha256Digest> = (0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(i as u32).to_be_bytes());
            b[4] = 0x61;
            Sha256Digest::from_bytes(b)
        })
        .collect();
    let full_pending_digs: BTreeSet<Sha256Digest> = (0..MAX_PENDING_QUARANTINE_REVOCATIONS)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&(i as u32).to_be_bytes());
            b[4] = 0x62;
            Sha256Digest::from_bytes(b)
        })
        .collect();
    let sat_child_state = ReleaseChannelState {
        channel_id: String::from("child"),
        tenant_id: t.clone(),
        pinned_snapshot_id: String::new(),
        pinned_catalog_digest: None,
        pinned_catalog_sequence: 0,
        inherited_sequence_floor: 0,
        inherited_sequence_floor_digest: None,
        min_release_age_secs: 0,
        parent_channel_id: Some(String::from("parent")),
        revoked_artifacts: full_arts,
        revoked_content_digests: full_digs,
        pending_quarantined_artifacts: full_pending_arts,
        pending_quarantined_digests: full_pending_digs,
        revocation_epoch: 0,
        revocation_quarantined: true,
        observed_sequence_digests: BTreeMap::new(),
        observed_sequence_evicted_through: 0,
        revocation_archive_checkpoint: None,
    };
    let mut sat_channels = BTreeMap::from([
        (
            String::from("parent"),
            ReleaseChannel::new("parent", t.clone(), 0)?,
        ),
        (
            String::from("child"),
            ReleaseChannel::restore(sat_child_state.clone(), &t)?,
        ),
    ]);
    let parent_before = sat_channels["parent"].snapshot_state();

    let mut snap_sat_1 = build_snapshot(vec![mk_revoked_art("parent-sat-1", 0xB1)])?;
    snap_sat_1.snapshot_id = String::from("snap-sat-1");
    snap_sat_1.catalog_sequence = 1;
    snap_sat_1.catalog_digest = compute_catalog_snapshot_digest(&snap_sat_1)?;
    let verified_sat_1 = verify_snapshot(snap_sat_1)?;

    assert_eq!(
        promote_channel_pointer(&mut sat_channels, "parent", &verified_sat_1, now, &[]),
        Err(PatchError::InvalidField {
            field: "pending_quarantined_artifacts",
        })
    );
    assert_eq!(sat_channels["parent"].snapshot_state(), parent_before);
    assert_eq!(sat_channels["child"].snapshot_state(), sat_child_state);

    let archive = InMemoryDurableRevocationArchive::new("archive-sat")?;
    assert_eq!(
        rotate_channel_revocation_epoch_with_archive(
            &mut sat_channels,
            "parent",
            &verified_sat_1,
            now,
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
            Some(&archive),
        ),
        Err(PatchError::InvalidField {
            field: "pending_quarantined_artifacts",
        })
    );
    assert_eq!(sat_channels["parent"].snapshot_state(), parent_before);
    assert_eq!(sat_channels["child"].snapshot_state(), sat_child_state);
    assert_eq!(archive.checkpoint(&t, "parent")?, None);

    // Also verify pending_quarantined_digests overflow fails closed atomically when
    // pending_quarantined_artifacts has headroom.
    let mut dig_only_child_state = sat_child_state;
    dig_only_child_state.pending_quarantined_artifacts.clear();
    let mut dig_channels = BTreeMap::from([
        (
            String::from("parent"),
            ReleaseChannel::new("parent", t.clone(), 0)?,
        ),
        (
            String::from("child"),
            ReleaseChannel::restore(dig_only_child_state.clone(), &t)?,
        ),
    ]);
    assert_eq!(
        promote_channel_pointer(&mut dig_channels, "parent", &verified_sat_1, now, &[]),
        Err(PatchError::InvalidField {
            field: "pending_quarantined_digests",
        })
    );
    assert_eq!(dig_channels["parent"].snapshot_state(), parent_before);
    assert_eq!(dig_channels["child"].snapshot_state(), dig_only_child_state);

    // 3. Anchored restore enforces expected_parent_channel_id and require_revocation_quarantined.
    let mut anchor = ChannelMonotonicAnchor {
        min_sequence_floor: 0,
        min_sequence_floor_digest: None,
        min_own_catalog_sequence: 0,
        min_own_catalog_digest: None,
        min_revocation_epoch: 0,
        required_revoked_artifacts: BTreeSet::new(),
        required_revoked_content_digests: BTreeSet::new(),
        required_sequence_digests: BTreeMap::new(),
        trusted_evicted_below_sequence: None,
        min_revocation_archive_checkpoint: None,
        expected_parent_channel_id: Some(Some(String::from("parent"))),
        require_revocation_quarantined: true,
    };
    assert!(ReleaseChannel::restore_anchored(dig_only_child_state.clone(), &t, &anchor).is_ok());

    let mut reparented_state = dig_only_child_state.clone();
    reparented_state.parent_channel_id = None;
    assert_eq!(
        ReleaseChannel::restore_anchored(reparented_state, &t, &anchor),
        Err(PatchError::ChannelHierarchyInvalid {
            reason: "restored channel parent linkage disagrees with monotonic anchor",
        })
    );
    let mut unquarantined_state = dig_only_child_state;
    unquarantined_state.pending_quarantined_digests.clear();
    unquarantined_state.revocation_quarantined = false;
    assert_eq!(
        ReleaseChannel::restore_anchored(unquarantined_state, &t, &anchor),
        Err(PatchError::ChannelHierarchyInvalid {
            reason: "restored channel cleared required revocation quarantine",
        })
    );
    anchor.expected_parent_channel_id = Some(Some(String::from("bad parent!")));
    assert_eq!(
        ReleaseChannel::restore_anchored(parent_before, &t, &anchor),
        Err(PatchError::InvalidField {
            field: "expected_parent_channel_id",
        })
    );
    Ok(())
}

#[test]
fn emergency_waiver_invalid_signature_fails_before_shared_key_check() -> Result<(), PatchError> {
    let t = tenant();
    let approver_a = principal("sec-approver-a")?;
    let approver_b = principal("sec-approver-b")?;
    let shared_keys = signer_keys("shared-key", 0x91);
    let waiver = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-waiver-order"),
        catalog_digest: Sha256Digest::from_bytes([0x21; 32]),
        artifact_id: String::from("pkg-sec"),
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("urgent zero-day patch"),
        issued_at_secs: 1_000,
        expires_at_secs: 5_000,
    };
    let payload = encode_emergency_waiver_payload(&waiver)?;
    let valid_env = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        payload,
        &shared_keys,
    )?;
    let mut bad_env = valid_env.clone();
    if let Some(comp) = bad_env.components.first_mut() {
        comp.signature[0] ^= 0xff;
    }
    let auth = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &shared_keys,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &shared_keys,
        },
    ];
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);

    // Invalid signature on approver A or approver B must fail cryptographically before leaking
    // whether the two approvers happen to share a key in the roster.
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(waiver.clone(), &bad_env, &valid_env, &auth, &crypto),
        Err(PatchError::CryptoPolicy(_))
    ));
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(waiver.clone(), &valid_env, &bad_env, &auth, &crypto),
        Err(PatchError::CryptoPolicy(_))
    ));
    // Once both signatures are cryptographically valid, shared keys are still rejected fail-closed.
    assert_eq!(
        VerifiedEmergencyAgeWaiver::verify(waiver, &valid_env, &valid_env, &auth, &crypto),
        Err(PatchError::InvalidEmergencyWaiver {
            reason: "dual approvers must not share cryptographic keys",
        })
    );
    Ok(())
}

#[test]
fn invalid_emergency_waiver_surfaces_distinct_status_and_collapses_through_dependencies()
-> Result<(), PatchError> {
    let t = tenant();
    let now = 20_000;
    let dep = ArtifactEntry {
        artifact_id: String::from("dep-young"),
        name: String::from("dep-pkg"),
        version: String::from("1.0.0"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Critical,
        content_digest: Sha256Digest::from_bytes([0x41; 32]),
        published_at_secs: now - 120,
        release_age_policy_secs: 3_600,
        requires_reboot: false,
        applicable_os_families: BTreeSet::from([String::from("linux-debian")]),
        dependencies: Vec::new(),
        supersedes: Vec::new(),
        revoked: false,
    };
    let app = ArtifactEntry {
        artifact_id: String::from("app-main"),
        name: String::from("app-pkg"),
        version: String::from("2.0.0"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Important,
        content_digest: Sha256Digest::from_bytes([0x42; 32]),
        published_at_secs: now - 10_000,
        release_age_policy_secs: 3_600,
        requires_reboot: false,
        applicable_os_families: BTreeSet::from([String::from("linux-debian")]),
        dependencies: vec![String::from("dep-young")],
        supersedes: Vec::new(),
        revoked: false,
    };

    let cat_signer = principal("cat-signer-waiver-dep")?;
    let cat_keys = signer_keys("cat-waiver-dep", 0x51);
    let approver_a = principal("approver-waiver-a")?;
    let approver_b = principal("approver-waiver-b")?;
    let keys_a = signer_keys("waiver-dep-a", 0x52);
    let keys_b = signer_keys("waiver-dep-b", 0x62);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);

    let mut snap = CatalogSnapshot {
        snapshot_id: String::from("snap-waiver-dep"),
        tenant_id: t.clone(),
        catalog_sequence: 1,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: now - 10,
        expires_at_secs: now + 3_600,
        signer_id: cat_signer.clone(),
        metadata_source: String::from("signed-mirror"),
        artifacts: BTreeMap::from([
            (dep.artifact_id.clone(), dep.clone()),
            (app.artifact_id.clone(), app.clone()),
        ]),
    };
    snap.catalog_digest = compute_catalog_snapshot_digest(&snap)?;
    let cat_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &cat_keys,
    )?;
    let auth = [
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &cat_signer,
            purpose: SignerPurpose::CatalogSnapshot,
            trusted_keys: &cat_keys,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &t,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_b,
        },
    ];
    let verified_snap = VerifiedCatalogSnapshot::verify(snap, &cat_env, &auth, &crypto)?;

    // Issue a dual-signed waiver for `dep-young` bound to the WRONG content digest.
    let bad_waiver = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-waiver-dep"),
        catalog_digest: verified_snap.snapshot().catalog_digest,
        artifact_id: String::from("dep-young"),
        content_digest: Sha256Digest::from_bytes([0x99; 32]),
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("mismatched digest waiver"),
        issued_at_secs: now - 60,
        expires_at_secs: now + 600,
    };
    let w_payload = encode_emergency_waiver_payload(&bad_waiver)?;
    let w_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        w_payload.clone(),
        &keys_a,
    )?;
    let w_env_b = sign_envelope(SignatureDomain::PatchEmergencyAgeWaiver, w_payload, &keys_b)?;
    let verified_bad_waiver =
        VerifiedEmergencyAgeWaiver::verify(bad_waiver, &w_env_a, &w_env_b, &auth, &crypto)?;

    // Also issue a valid waiver for promotion so the channel can pin `verified_snap`.
    let good_waiver = EmergencyAgeWaiver {
        tenant_id: t.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("snap-waiver-dep"),
        catalog_digest: verified_snap.snapshot().catalog_digest,
        artifact_id: String::from("dep-young"),
        content_digest: dep.content_digest,
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("valid promotion waiver"),
        issued_at_secs: now - 60,
        expires_at_secs: now + 600,
    };
    let gw_payload = encode_emergency_waiver_payload(&good_waiver)?;
    let gw_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        gw_payload.clone(),
        &keys_a,
    )?;
    let gw_env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        gw_payload,
        &keys_b,
    )?;
    let verified_good_waiver =
        VerifiedEmergencyAgeWaiver::verify(good_waiver, &gw_env_a, &gw_env_b, &auth, &crypto)?;

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 3_600)?,
    )]);
    promote_channel_pointer(
        &mut channels,
        "prod",
        &verified_snap,
        now,
        &[verified_good_waiver],
    )?;

    let endpoint = EndpointPatchProfile {
        tenant_id: t,
        target_scope: String::from("prod-web"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };
    let ctx = PatchEligibilityContext {
        rules: &[],
        decisions: &[],
        waivers: &[verified_bad_waiver],
        now_secs: now,
    };

    let dep_report = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "dep-young",
        &ctx,
    )?;
    assert_eq!(
        dep_report.installability,
        InstallabilityStatus::BlockedByInvalidEmergencyWaiver {
            observed_age_secs: 120,
            required_age_secs: 3_600,
            reason: "waiver content digest does not match target artifact payload",
        }
    );

    let app_report = evaluate_patch_eligibility(
        &verified_snap,
        &channels,
        "prod",
        &endpoint,
        "app-main",
        &ctx,
    )?;
    assert_eq!(
        app_report.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-young"),
            root_cause_artifact_id: String::from("dep-young"),
            root_cause_kind: DependencyBlockKind::BlockedByInvalidEmergencyWaiver {
                observed_age_secs: 120,
                required_age_secs: 3_600,
                reason: "waiver content digest does not match target artifact payload",
            },
        }
    );
    Ok(())
}

#[test]
fn canonical_label_lexical_boundary_pins_byte_exact_contract() -> Result<(), PatchError> {
    let owner = principal("policy-owner")?;
    let max_name = "a".repeat(MAX_ARTIFACT_NAME_BYTES);
    let over_max_name = "a".repeat(MAX_ARTIFACT_NAME_BYTES + 1);
    let max_version = "1".repeat(MAX_ARTIFACT_VERSION_BYTES);
    let over_max_version = "1".repeat(MAX_ARTIFACT_VERSION_BYTES + 1);

    let accepted_names = [
        "openssl",
        "OpenSSL",
        "Visual C++ Redistributable",
        "pkg\u{00A0}name",
        "openssl\u{200B}fips",
        "pkg\u{200C}a",
        "pkg\u{FEFF}a",
        max_name.as_str(),
    ];
    let accepted_versions = [
        "1.0.0-rc1",
        "1.0.0-RC1",
        "1.0 build 2",
        "1.0\u{00A0}2",
        "1.0\u{200B}2",
        "1.0\u{200D}2",
        "1.0\u{FEFF}2",
        max_version.as_str(),
    ];
    let rejected_common = [
        "",
        " openssl",
        "openssl ",
        "\topenssl",
        "openssl\r",
        "\u{00A0}openssl",
        "openssl\u{3000}",
        "\u{2009}1.0",
        "1.0\u{2028}",
        "open\0ssl",
        "open\x1fssl",
        "open\x7fssl",
        "open\nssl",
        "open\tssl",
        "open\u{0085}ssl",
        "open\u{009F}ssl",
    ];

    for name in accepted_names {
        assert!(
            is_valid_canonical_label(name, MAX_ARTIFACT_NAME_BYTES),
            "accepted name `{name:?}` must satisfy is_valid_canonical_label"
        );
        let snap = build_snapshot(vec![sample_artifact("art-ok", name, "1.0.0", 1_000)?])?;
        assert_eq!(snap.validate_structure(), Ok(()));
        let rule = VersionControlRule {
            rule_id: String::from("rule-ok"),
            tenant_id: tenant(),
            artifact_name: String::from(name),
            kind: VersionControlKind::Exclusion,
            owner: owner.clone(),
            reason: String::from("byte-exact boundary test"),
            expires_at_secs: 50_000,
        };
        assert_eq!(rule.validate(), Ok(()));
    }

    for version in accepted_versions {
        assert!(
            is_valid_canonical_label(version, MAX_ARTIFACT_VERSION_BYTES),
            "accepted version `{version:?}` must satisfy is_valid_canonical_label"
        );
        let snap = build_snapshot(vec![sample_artifact("art-ok", "openssl", version, 1_000)?])?;
        assert_eq!(snap.validate_structure(), Ok(()));
        for kind in [
            VersionControlKind::Blocklist {
                blocked_version: String::from(version),
            },
            VersionControlKind::Pin {
                pinned_version: String::from(version),
            },
        ] {
            let rule = VersionControlRule {
                rule_id: String::from("rule-ver-ok"),
                tenant_id: tenant(),
                artifact_name: String::from("openssl"),
                kind,
                owner: owner.clone(),
                reason: String::from("byte-exact version boundary test"),
                expires_at_secs: 50_000,
            };
            assert_eq!(rule.validate(), Ok(()));
        }
    }

    for bad_name in rejected_common
        .iter()
        .copied()
        .chain(std::iter::once(over_max_name.as_str()))
    {
        assert!(
            !is_valid_canonical_label(bad_name, MAX_ARTIFACT_NAME_BYTES),
            "rejected name `{bad_name:?}` must fail is_valid_canonical_label"
        );
        let snap = build_snapshot(vec![sample_artifact("art-bad", bad_name, "1.0.0", 1_000)?])?;
        assert_eq!(
            snap.validate_structure(),
            Err(PatchError::InvalidField {
                field: "artifact_entry"
            })
        );
        let rule = VersionControlRule {
            rule_id: String::from("rule-bad"),
            tenant_id: tenant(),
            artifact_name: String::from(bad_name),
            kind: VersionControlKind::Exclusion,
            owner: owner.clone(),
            reason: String::from("rejected name boundary test"),
            expires_at_secs: 50_000,
        };
        assert_eq!(
            rule.validate(),
            Err(PatchError::InvalidField {
                field: "version_control_rule"
            })
        );
    }

    for bad_version in rejected_common
        .iter()
        .copied()
        .chain(std::iter::once(over_max_version.as_str()))
    {
        assert!(
            !is_valid_canonical_label(bad_version, MAX_ARTIFACT_VERSION_BYTES),
            "rejected version `{bad_version:?}` must fail is_valid_canonical_label"
        );
        let snap = build_snapshot(vec![sample_artifact(
            "art-bad-ver",
            "openssl",
            bad_version,
            1_000,
        )?])?;
        assert_eq!(
            snap.validate_structure(),
            Err(PatchError::InvalidField {
                field: "artifact_entry"
            })
        );
        let block_rule = VersionControlRule {
            rule_id: String::from("rule-bad-block"),
            tenant_id: tenant(),
            artifact_name: String::from("openssl"),
            kind: VersionControlKind::Blocklist {
                blocked_version: String::from(bad_version),
            },
            owner: owner.clone(),
            reason: String::from("rejected blocklist version"),
            expires_at_secs: 50_000,
        };
        assert_eq!(
            block_rule.validate(),
            Err(PatchError::InvalidField {
                field: "blocked_version"
            })
        );
        let pin_rule = VersionControlRule {
            rule_id: String::from("rule-bad-pin"),
            tenant_id: tenant(),
            artifact_name: String::from("openssl"),
            kind: VersionControlKind::Pin {
                pinned_version: String::from(bad_version),
            },
            owner: owner.clone(),
            reason: String::from("rejected pin version"),
            expires_at_secs: 50_000,
        };
        assert_eq!(
            pin_rule.validate(),
            Err(PatchError::InvalidField {
                field: "pinned_version"
            })
        );
    }

    Ok(())
}

#[test]
fn canonical_label_rule_matching_is_byte_exact_across_case_space_and_format_variants()
-> Result<(), PatchError> {
    let t = tenant();
    let owner = principal("policy-owner")?;
    let now = 20_000;
    let published = 10_000;

    let snap = build_snapshot(vec![
        sample_artifact("pkg-lower", "openssl", "1.0.0-rc1", published)?,
        sample_artifact("pkg-upper", "OpenSSL", "1.0.0-RC1", published)?,
        sample_artifact(
            "pkg-zwsp",
            "openssl\u{200B}",
            "1.0.0\u{200B}-rc1",
            published,
        )?,
        sample_artifact("pkg-space", "open ssl", "1.0.0 rc1", published)?,
    ])?;
    let verified = verify_snapshot(snap)?;

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", t.clone(), 3_600)?,
    )]);
    promote_channel_pointer(&mut channels, "prod", &verified, now, &[])?;

    let endpoint = EndpointPatchProfile {
        tenant_id: t.clone(),
        target_scope: String::from("prod-web"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    let eval_with = |rules: &[VersionControlRule], artifact_id: &str| {
        let ctx = PatchEligibilityContext {
            rules,
            decisions: &[],
            waivers: &[],
            now_secs: now,
        };
        evaluate_patch_eligibility(&verified, &channels, "prod", &endpoint, artifact_id, &ctx)
    };

    // Case-distinct exclusion rule for "OpenSSL" matches only "pkg-upper".
    let excl_upper = [VersionControlRule {
        rule_id: String::from("excl-upper"),
        tenant_id: t.clone(),
        artifact_name: String::from("OpenSSL"),
        kind: VersionControlKind::Exclusion,
        owner: owner.clone(),
        reason: String::from("exclude uppercase label only"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&excl_upper, "pkg-upper")?.installability,
        InstallabilityStatus::BlockedByExclusion {
            rule_id: String::from("excl-upper")
        }
    );
    for other in ["pkg-lower", "pkg-zwsp", "pkg-space"] {
        assert_eq!(
            eval_with(&excl_upper, other)?.installability,
            InstallabilityStatus::Installable,
            "rule for `OpenSSL` must not match distinct artifact `{other}`"
        );
    }

    // Zero-width format character label remains distinct from plain ASCII label.
    let excl_zwsp = [VersionControlRule {
        rule_id: String::from("excl-zwsp"),
        tenant_id: t.clone(),
        artifact_name: String::from("openssl\u{200B}"),
        kind: VersionControlKind::Exclusion,
        owner: owner.clone(),
        reason: String::from("exclude zero-width label only"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&excl_zwsp, "pkg-zwsp")?.installability,
        InstallabilityStatus::BlockedByExclusion {
            rule_id: String::from("excl-zwsp")
        }
    );
    for other in ["pkg-lower", "pkg-upper", "pkg-space"] {
        assert_eq!(
            eval_with(&excl_zwsp, other)?.installability,
            InstallabilityStatus::Installable
        );
    }

    // Interior-space label remains distinct from unspaced label.
    let excl_space = [VersionControlRule {
        rule_id: String::from("excl-space"),
        tenant_id: t.clone(),
        artifact_name: String::from("open ssl"),
        kind: VersionControlKind::Exclusion,
        owner: owner.clone(),
        reason: String::from("exclude interior-space label only"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&excl_space, "pkg-space")?.installability,
        InstallabilityStatus::BlockedByExclusion {
            rule_id: String::from("excl-space")
        }
    );
    for other in ["pkg-lower", "pkg-upper", "pkg-zwsp"] {
        assert_eq!(
            eval_with(&excl_space, other)?.installability,
            InstallabilityStatus::Installable
        );
    }

    // Blocklist version matching is byte-exact (case-distinct version does not match).
    let block_case_mismatch = [VersionControlRule {
        rule_id: String::from("block-upper-ver"),
        tenant_id: t.clone(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Blocklist {
            blocked_version: String::from("1.0.0-RC1"),
        },
        owner: owner.clone(),
        reason: String::from("case mismatch must not block lowercase version"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&block_case_mismatch, "pkg-lower")?.installability,
        InstallabilityStatus::Installable
    );
    assert_eq!(
        eval_with(&block_case_mismatch, "pkg-upper")?.installability,
        InstallabilityStatus::Installable
    );

    let block_exact = [VersionControlRule {
        rule_id: String::from("block-lower-ver"),
        tenant_id: t.clone(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Blocklist {
            blocked_version: String::from("1.0.0-rc1"),
        },
        owner: owner.clone(),
        reason: String::from("exact lowercase version match"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&block_exact, "pkg-lower")?.installability,
        InstallabilityStatus::BlockedByBlocklist {
            rule_id: String::from("block-lower-ver")
        }
    );
    assert_eq!(
        eval_with(&block_exact, "pkg-upper")?.installability,
        InstallabilityStatus::Installable
    );

    // Pin version matching is byte-exact on both package name and pinned version.
    let pin_case_mismatch = [VersionControlRule {
        rule_id: String::from("pin-upper-mismatch"),
        tenant_id: t.clone(),
        artifact_name: String::from("OpenSSL"),
        kind: VersionControlKind::Pin {
            pinned_version: String::from("1.0.0-rc1"),
        },
        owner: owner.clone(),
        reason: String::from("pin uppercase package to lowercase version"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&pin_case_mismatch, "pkg-upper")?.installability,
        InstallabilityStatus::BlockedByPin {
            rule_id: String::from("pin-upper-mismatch"),
            pinned_version: String::from("1.0.0-rc1"),
        }
    );
    assert_eq!(
        eval_with(&pin_case_mismatch, "pkg-lower")?.installability,
        InstallabilityStatus::Installable
    );

    let pin_exact = [VersionControlRule {
        rule_id: String::from("pin-upper-exact"),
        tenant_id: t,
        artifact_name: String::from("OpenSSL"),
        kind: VersionControlKind::Pin {
            pinned_version: String::from("1.0.0-RC1"),
        },
        owner,
        reason: String::from("exact pin match"),
        expires_at_secs: now + 3_600,
    }];
    assert_eq!(
        eval_with(&pin_exact, "pkg-upper")?.installability,
        InstallabilityStatus::Installable
    );
    assert_eq!(
        eval_with(&pin_exact, "pkg-lower")?.installability,
        InstallabilityStatus::Installable
    );

    Ok(())
}
