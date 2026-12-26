//! End-to-end integration tests for `munio-patch` + `munio-kernel::{window, gate}`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, TrustedComponentKey, encode_signature_preimage,
    signature_context,
};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput,
    SafetyGateBlockReason, SafetyValue, TargetSelection,
};
use munio_kernel::gate::{
    GateDecision, GatePolicy, HealthPredicateStatus, HealthSignalObservation, RationalThreshold,
    RequiredHealthSignal, denominator as cohort_denominator,
};
use munio_kernel::window::{
    InstantResolution, PinnedTimezoneRules, ScopedWindow, TzTransition, WindowError,
    WindowInterval, WindowScopeKey, evaluate_overlapping_windows,
};
use munio_patch::campaign::{
    ActiveHoursWindow, CampaignRevision, CampaignRevisionSpec, CampaignState,
    ComplianceEvidenceMetadata, DeliveryOutcome, EffectivePauseStatus, EndpointAdmissionRequest,
    EndpointAdmissionTicket, EndpointExecutionLedger, EndpointExecutionState, EndpointPowerState,
    ExecutionEnvironment, MAX_WINDOW_REGISTRY_ENDPOINTS, MAX_WINDOW_REGISTRY_PINNED_TIMEZONES,
    MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT, MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS,
    MAX_WINDOW_REGISTRY_WINDOWS, MAX_WINDOW_REVISION_ID_BYTES, MaintenanceWindowRegistry,
    PauseConfirmationInput, PauseReceipt, PowerWakePolicy, RebootAction, RebootDeadlinePolicy,
    RetiredCampaignArchive, RingBuildSpec, RingState, RingTemplate, UnstartedEndpointStatus,
    VerifiedPauseReceipt, build_patch_compliance_evidence_signing_payload, compute_cohort_digest,
    compute_pinned_timezone_rules_digest, compute_window_registry_digest,
    emit_patch_compliance_evidence, encode_pause_receipt_payload, evaluate_reboot_action,
    resolve_pinned_window_instants,
};
use munio_patch::catalog::{
    ApplicabilityStatus, ArtifactEntry, AuthorizedSigner, CatalogMetadataProvider, CatalogSnapshot,
    DecisionNotToPatch, DependencyBlockKind, EmergencyAgeWaiver, EndpointPatchProfile,
    InstallabilityStatus, OfflineBundleImportContext, OfflineCatalogBundle, PatchCryptoContext,
    PatchEligibilityContext, PatchSlaPolicy, PatchSlaStatus, ReleaseChannel, SignerPurpose,
    UpdateKind, UpdateSeverity, VerifiedCatalogSnapshot, VerifiedDecisionNotToPatch,
    VerifiedEmergencyAgeWaiver, VersionControlKind, VersionControlRule, cascade_revocation,
    compute_catalog_snapshot_digest, encode_catalog_snapshot_payload,
    encode_decision_not_to_patch_payload, encode_emergency_waiver_payload,
    encode_offline_bundle_payload, evaluate_patch_eligibility, evaluate_sla_status,
    import_offline_catalog_bundle, promote_channel_pointer, promote_imported_offline_catalog,
};
use munio_patch::error::PatchError;
use munio_patch::recovery::{
    MAX_REVERSAL_FIXTURE_AGE_SECS, MechanismGuarantee, RecoveryClass, RecoveryPlan,
    ReversalFixtureAttestation, VerifiedReversalFixture, encode_reversal_fixture_payload,
};

struct DeterministicSuiteVerifier;

impl DeterministicSuiteVerifier {
    fn sign_component(
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, DigestError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(algorithm.as_bytes());
        buf.push(0);
        buf.extend_from_slice(public_key);
        buf.push(0);
        if let Some(ctx) = context {
            buf.push(1);
            buf.extend_from_slice(ctx);
        } else {
            buf.push(0);
        }
        buf.push(0);
        buf.extend_from_slice(preimage);
        Ok(try_sha512(&buf)?.as_bytes().to_vec())
    }
}

impl SignatureVerifier for DeterministicSuiteVerifier {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::sign_component(algorithm, public_key, message, context)
            .is_ok_and(|expected| expected == signature)
    }
}

fn signer_keys(tag: &str, seed: u8) -> Vec<TrustedComponentKey> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, alg)| TrustedComponentKey {
            algorithm: (*alg).to_owned(),
            key_id: format!("{tag}-{alg}-k{idx}"),
            public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
        })
        .collect()
}

fn sign_envelope(
    domain: SignatureDomain,
    payload: Vec<u8>,
    keys: &[TrustedComponentKey],
) -> Result<CoSignatureEnvelope, DigestError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let mut components = Vec::with_capacity(keys.len());
    for key in keys {
        let preimage =
            encode_signature_preimage(domain, suite, &key.algorithm, &payload).unwrap_or_default();
        let ctx = signature_context(domain, &key.algorithm).ok().flatten();
        let sig = DeterministicSuiteVerifier::sign_component(
            &key.algorithm,
            &key.public_key,
            &preimage,
            ctx,
        )?;
        components.push(ComponentSignature {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            signature: sig,
        });
    }
    Ok(CoSignatureEnvelope {
        domain,
        suite,
        subject_sha256: try_sha256(&payload)?,
        subject_sha512: try_sha512(&payload)?,
        canonical_subject: payload,
        components,
    })
}

fn crypto_ctx(verifier: &DeterministicSuiteVerifier) -> PatchCryptoContext<'_> {
    PatchCryptoContext {
        profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier,
    }
}

struct InMemoryCatalogProvider {
    snapshots: BTreeMap<String, VerifiedCatalogSnapshot>,
}

impl CatalogMetadataProvider for InMemoryCatalogProvider {
    fn fetch_snapshot(
        &self,
        tenant_id: &TenantId,
        snapshot_id: &str,
    ) -> Result<VerifiedCatalogSnapshot, PatchError> {
        let Some(snap) = self.snapshots.get(snapshot_id) else {
            return Err(PatchError::ArtifactNotFound {
                artifact_id: snapshot_id.to_owned(),
            });
        };
        if snap.snapshot().tenant_id != *tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        Ok(snap.clone())
    }
}

fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::parse(raw)?)
}

fn build_snapshot(
    tenant_id: &TenantId,
    published_at_secs: i64,
    signer_id: PrincipalId,
) -> Result<CatalogSnapshot, Box<dyn std::error::Error>> {
    let mut os = BTreeSet::new();
    os.insert(String::from("linux-debian"));

    let art_base = ArtifactEntry {
        artifact_id: String::from("openssl-3.0.14"),
        name: String::from("openssl"),
        version: String::from("3.0.14"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Critical,
        content_digest: Sha256Digest::from_bytes([0x11; 32]),
        published_at_secs,
        release_age_policy_secs: 86_400,
        requires_reboot: true,
        applicable_os_families: os.clone(),
        dependencies: vec![],
        supersedes: vec![String::from("openssl-3.0.13")],
        revoked: false,
    };

    let art_old = ArtifactEntry {
        artifact_id: String::from("openssl-3.0.13"),
        name: String::from("openssl"),
        version: String::from("3.0.13"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Important,
        content_digest: Sha256Digest::from_bytes([0x10; 32]),
        published_at_secs: published_at_secs - 100_000,
        release_age_policy_secs: 86_400,
        requires_reboot: true,
        applicable_os_families: os,
        dependencies: vec![],
        supersedes: vec![],
        revoked: false,
    };

    let mut artifacts = BTreeMap::new();
    artifacts.insert(art_base.artifact_id.clone(), art_base);
    artifacts.insert(art_old.artifact_id.clone(), art_old);

    let mut snapshot = CatalogSnapshot {
        snapshot_id: String::from("cat-2026-12-15"),
        tenant_id: tenant_id.clone(),
        catalog_sequence: 10,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: published_at_secs,
        expires_at_secs: published_at_secs + 30 * 86_400,
        signer_id,
        metadata_source: String::from("airgap-bundle"),
        artifacts,
    };
    snapshot.catalog_digest = compute_catalog_snapshot_digest(&snapshot)?;
    Ok(snapshot)
}

#[test]
fn end_to_end_airgap_catalog_channel_revocation_eligibility_and_sla()
-> Result<(), Box<dyn std::error::Error>> {
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let tenant_id = TenantId::from_bytes([0x42; 16]);
    let published_at = 1_765_800_000i64;
    let now_too_early = published_at + 3_600;
    let now_mature = published_at + 100_000;

    let catalog_signer = principal("svc:catalog-signer")?;
    let catalog_keys = signer_keys("catalog-signer", 0x10);
    let catalog_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &catalog_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &catalog_keys,
    }];

    let bundle_signer = principal("svc:bundle-signer")?;
    let bundle_keys = signer_keys("bundle-signer", 0x20);
    let bundle_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &bundle_signer,
        purpose: SignerPurpose::OfflineBundle,
        trusted_keys: &bundle_keys,
    }];

    let approver_a = principal("user:sec-lead")?;
    let approver_b = principal("user:ops-lead")?;
    let approver_a_keys = signer_keys("sec-lead", 0x30);
    let approver_b_keys = signer_keys("ops-lead", 0x40);
    let approver_auth = [
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &approver_a_keys,
        },
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &approver_b_keys,
        },
    ];

    let ciso = principal("user:ciso")?;
    let ciso_keys = signer_keys("ciso", 0x50);
    let ciso_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &ciso,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &ciso_keys,
    }];

    let snap = build_snapshot(&tenant_id, published_at, catalog_signer.clone())?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap)?,
        &catalog_keys,
    )?;
    let bundle_payload = encode_offline_bundle_payload(
        &tenant_id,
        "production",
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
        target_channel_id: String::from("production"),
        catalog_sequence: snap.catalog_sequence,
        expires_at_secs: snap.expires_at_secs,
        declared_catalog_digest: snap.catalog_digest,
        bundle_signer_id: bundle_signer.clone(),
        bundle_envelope: bundle_env,
        snapshot_envelope: snap_env,
        snapshot: snap,
    };

    let mut import_channels = BTreeMap::new();
    import_channels.insert(
        String::from("production"),
        ReleaseChannel::new("production", tenant_id.clone(), 86_400)?,
    );

    // Blocked by release-age gate without a dual-approved emergency waiver.
    let too_early = import_offline_catalog_bundle(
        &tenant_id,
        &import_channels,
        "production",
        bundle.clone(),
        &OfflineBundleImportContext {
            authorized_bundle_signers: &bundle_auth,
            authorized_catalog_signers: &catalog_auth,
            crypto: &crypto,
            now_secs: now_too_early,
            waivers: &[],
        },
    );
    assert!(matches!(
        too_early,
        Err(PatchError::ReleaseAgeNotMet { .. })
    ));

    // Auditable dual-approver emergency waiver admits the urgent security patch before release age elapses.
    let waiver_raw = EmergencyAgeWaiver {
        tenant_id: tenant_id.clone(),
        channel_id: String::from("production"),
        snapshot_id: bundle.snapshot.snapshot_id.clone(),
        catalog_digest: bundle.snapshot.catalog_digest,
        artifact_id: String::from("openssl-3.0.14"),
        content_digest: Sha256Digest::from_bytes([0x11; 32]),
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("actively exploited remote vulnerability"),
        issued_at_secs: now_too_early - 60,
        expires_at_secs: now_too_early + 7_200,
    };
    let waiver_payload = encode_emergency_waiver_payload(&waiver_raw)?;
    let waiver_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        waiver_payload.clone(),
        &approver_a_keys,
    )?;
    let waiver_env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        waiver_payload,
        &approver_b_keys,
    )?;
    let verified_waiver = VerifiedEmergencyAgeWaiver::verify(
        waiver_raw,
        &waiver_env_a,
        &waiver_env_b,
        &approver_auth,
        &crypto,
    )?;

    let standalone_snap = VerifiedCatalogSnapshot::verify(
        bundle.snapshot.clone(),
        &bundle.snapshot_envelope,
        &catalog_auth,
        &crypto,
    )?;
    let imported = import_offline_catalog_bundle(
        &tenant_id,
        &import_channels,
        "production",
        bundle,
        &OfflineBundleImportContext {
            authorized_bundle_signers: &bundle_auth,
            authorized_catalog_signers: &catalog_auth,
            crypto: &crypto,
            now_secs: now_too_early,
            waivers: std::slice::from_ref(&verified_waiver),
        },
    )?;
    assert_eq!(
        imported.bundle_policy_decision(),
        imported.snapshot_policy_decision()
    );
    assert_eq!(imported.target_channel_id(), "production");

    let mut provider_map = BTreeMap::new();
    provider_map.insert(
        standalone_snap.snapshot().snapshot_id.clone(),
        standalone_snap,
    );
    let provider = InMemoryCatalogProvider {
        snapshots: provider_map,
    };
    let fetched = provider.fetch_snapshot(&tenant_id, "cat-2026-12-15")?;

    let mut channels = BTreeMap::new();
    let canary_ch = ReleaseChannel::new("canary", tenant_id.clone(), 43_200)?;
    let prod_ch = ReleaseChannel::new_child("production", &canary_ch, 86_400)?;
    channels.insert(String::from("canary"), canary_ch);
    channels.insert(String::from("production"), prod_ch);

    // Offline bundle imported for "production" promotes only its cryptographically bound
    // destination channel and leaves sibling/parent channels untouched.
    assert_eq!(imported.target_channel_id(), "production");
    promote_imported_offline_catalog(&mut channels, &imported, now_mature, &[])?;
    let canary_after = channels.get("canary").ok_or("missing canary channel")?;
    assert_eq!(canary_after.pinned_catalog_sequence(), 0);
    let prod = channels
        .get("production")
        .ok_or("missing production channel")?;
    assert_eq!(prod.pinned_snapshot_id(), "cat-2026-12-15");
    assert_eq!(
        prod.pinned_catalog_digest(),
        Some(fetched.snapshot().catalog_digest)
    );
    assert_eq!(prod.pinned_catalog_sequence(), 10);

    let endpoint = EndpointPatchProfile {
        tenant_id: tenant_id.clone(),
        target_scope: String::from("site:hospital-east"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    let pin_rule = VersionControlRule {
        rule_id: String::from("pin-openssl"),
        tenant_id: tenant_id.clone(),
        artifact_name: String::from("openssl"),
        kind: VersionControlKind::Pin {
            pinned_version: String::from("3.0.13"),
        },
        owner: principal("user:app-owner")?,
        reason: String::from("legacy connector validation in progress"),
        expires_at_secs: now_mature + 86_400,
    };

    let report = evaluate_patch_eligibility(
        &fetched,
        &channels,
        "production",
        &endpoint,
        "openssl-3.0.14",
        &PatchEligibilityContext {
            rules: std::slice::from_ref(&pin_rule),
            decisions: &[],
            waivers: &[],
            now_secs: now_mature,
        },
    )?;
    assert_eq!(report.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        report.installability,
        InstallabilityStatus::BlockedByPin {
            rule_id: String::from("pin-openssl"),
            pinned_version: String::from("3.0.13"),
        }
    );

    // Expiring owner-signed decision-not-to-patch defers while active, never marks remediated.
    let dntp_raw = DecisionNotToPatch {
        decision_id: String::from("dntp-001"),
        tenant_id: tenant_id.clone(),
        artifact_id: String::from("openssl-3.0.14"),
        content_digest: Sha256Digest::from_bytes([0x11; 32]),
        target_scope: String::from("site:hospital-east"),
        owner: ciso.clone(),
        justification: String::from("clinical freeze window"),
        compensating_controls: String::from("network segmentation and WAF"),
        issued_at_secs: now_mature - 3_600,
        expires_at_secs: now_mature + 3_600,
    };
    let dntp_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        encode_decision_not_to_patch_payload(&dntp_raw)?,
        &ciso_keys,
    )?;
    let dntp = VerifiedDecisionNotToPatch::verify(dntp_raw, &dntp_env, &ciso_auth, &crypto)?;

    let deferred = evaluate_patch_eligibility(
        &fetched,
        &channels,
        "production",
        &endpoint,
        "openssl-3.0.14",
        &PatchEligibilityContext {
            rules: &[],
            decisions: std::slice::from_ref(&dntp),
            waivers: &[],
            now_secs: now_mature,
        },
    )?;
    assert_eq!(
        deferred.installability,
        InstallabilityStatus::DeferredByDecisionNotToPatch {
            decision_id: String::from("dntp-001"),
        }
    );

    // Cascading revocation from canary propagates to production and blocks installability.
    let revoked_channels = cascade_revocation(&mut channels, "canary", "openssl-3.0.14")?;
    assert_eq!(revoked_channels, vec!["canary", "production"]);
    let blocked = evaluate_patch_eligibility(
        &fetched,
        &channels,
        "production",
        &endpoint,
        "openssl-3.0.14",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: &[],
            now_secs: now_mature,
        },
    )?;
    assert_eq!(blocked.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(
        blocked.installability,
        InstallabilityStatus::BlockedByRevocation
    );

    // SLA evaluation distinguishes waived-until-expiry, within-SLA, and breached states.
    let sla = PatchSlaPolicy {
        critical_max_secs: 172_800,
        important_max_secs: 604_800,
        moderate_max_secs: 2_592_000,
        low_max_secs: 7_776_000,
        warning_lead_secs: 21_600,
    };
    let art = fetched
        .snapshot()
        .artifacts
        .get("openssl-3.0.14")
        .ok_or("missing openssl artifact")?;
    assert_eq!(
        evaluate_sla_status(&endpoint, art, false, &sla, Some(&dntp), now_mature)?,
        PatchSlaStatus::WaivedUntilExpiry {
            decision_id: String::from("dntp-001"),
            expires_at_secs: now_mature + 3_600,
        }
    );
    assert_eq!(
        evaluate_sla_status(&endpoint, art, false, &sla, None, now_mature)?,
        PatchSlaStatus::WithinSla {
            remaining_secs: 72_800,
        }
    );
    assert_eq!(
        evaluate_sla_status(&endpoint, art, false, &sla, None, published_at + 200_000)?,
        PatchSlaStatus::Breached {
            overdue_secs: 27_200,
        }
    );

    Ok(())
}

#[test]
fn end_to_end_campaign_dst_window_safety_gate_pause_and_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let tenant_id = TenantId::from_bytes([0x77; 16]);

    // Pinned timezone rules resolve DST fall-back fold to earlier UTC offset after digest verification.
    let mut tz = PinnedTimezoneRules {
        timezone_id: String::from("Europe/Paris"),
        timezone_rules_digest: Sha256Digest::from_bytes([0u8; 32]),
        base_offset_secs: 7_200,
        transitions: vec![TzTransition {
            utc_epoch_secs: 1_761_440_400, // 2025-10-26 01:00:00 UTC (03:00 CEST -> 02:00 CET)
            offset_before_secs: 7_200,
            offset_after_secs: 3_600,
        }],
    };
    let fold_local = 1_761_440_400 + 3_600 + 1_800; // 02:30 local (ambiguous fold)
    let expected_tz_digest = compute_pinned_timezone_rules_digest(&tz)?;
    assert_eq!(
        resolve_pinned_window_instants(&[fold_local], &tz, &expected_tz_digest),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );
    tz.timezone_rules_digest = expected_tz_digest;
    let resolved = resolve_pinned_window_instants(&[fold_local], &tz, &expected_tz_digest)?;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].resolution, InstantResolution::FoldEarlierOffset);
    assert_eq!(resolved[0].offset_secs, 7_200);
    let window_start = resolved[0].utc_epoch_secs;
    let now_secs = window_start;

    let content_digest = Sha256Digest::from_bytes([0x33; 32]);

    // Recovery taxonomy with signed reversal-fixture witness bound to content_digest.
    let fixture_signer = principal("svc:reversal-lab")?;
    let fixture_keys = signer_keys("reversal-lab", 0x65);
    let fixture_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &fixture_signer,
        purpose: SignerPurpose::ReversalFixture,
        trusted_keys: &fixture_keys,
    }];
    let fixture_att = ReversalFixtureAttestation {
        tenant_id: tenant_id.clone(),
        fixture_id: String::from("fix-ostree-boot-slot"),
        content_digest,
        fixture_digest: Sha256Digest::from_bytes([0xCC; 32]),
        mechanism: MechanismGuarantee::AtomicImage,
        support_profile_id: String::from("linux-ostree-x86_64"),
        signer_id: fixture_signer.clone(),
        verified_at_secs: now_secs - 1_000,
    };
    let fixture_env = sign_envelope(
        SignatureDomain::PatchReversalFixture,
        encode_reversal_fixture_payload(&fixture_att)?,
        &fixture_keys,
    )?;
    let verified_fixture =
        VerifiedReversalFixture::verify(fixture_att, &fixture_env, &fixture_auth, &crypto)?;
    let recovery = RecoveryPlan {
        class: RecoveryClass::TestedReversal,
        mechanism: MechanismGuarantee::AtomicImage,
        support_profile_id: String::from("linux-ostree-x86_64"),
        reversal_fixture: Some(verified_fixture),
        max_fixture_age_secs: Some(MAX_REVERSAL_FIXTURE_AGE_SECS),
        uninstall_window_expires_at_secs: None,
        operator_instructions: String::from(
            "Automatic fallback to previous signed boot deployment.",
        ),
    };
    assert_eq!(
        recovery.class_qualified_label(),
        "tested_reversal (atomic-image)"
    );

    let endpoint_scopes = BTreeSet::from([String::from("site:hospital-east")]);
    let win_a = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant_id.clone(),
            target_scope: String::from("site:hospital-east"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x44; 32]),
        interval: WindowInterval::new(window_start, window_start + 7_200)?,
    };
    let mut endpoint_scope_memberships = BTreeMap::new();
    for idx in 1..=20u32 {
        endpoint_scope_memberships.insert(format!("ep-canary-{idx:02}"), endpoint_scopes.clone());
    }
    endpoint_scope_memberships.insert(String::from("ep-broad-01"), endpoint_scopes.clone());
    let window_registry = MaintenanceWindowRegistry {
        tenant_id: tenant_id.clone(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![win_a.clone()],
        endpoint_scope_memberships,
        pinned_timezone_digests: BTreeMap::from([(tz.timezone_id.clone(), expected_tz_digest)]),
    };
    assert_eq!(
        window_registry.resolve_pinned_window_instants(&[fold_local], &tz)?,
        resolved
    );
    let window_registry_digest = compute_window_registry_digest(&window_registry)?;

    // Copy-by-value ring templates construct a two-ring campaign with cohort- and window-bound digests.
    let gate_policy = GatePolicy {
        min_success_rate: RationalThreshold::new(95, 100)?,
        max_failure_rate: Some(RationalThreshold::new(5, 100)?),
        minimum_sample: 1,
        required_soak_secs: 300,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal::new("canary-health", 600)],
    };
    let mut canary_template = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy.clone(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: window_registry_digest,
    };
    let prod_template = RingTemplate {
        name: String::from("broad"),
        gate_policy,
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: window_registry_digest,
    };

    let mut canary_cohort = BTreeSet::new();
    for idx in 1..=20u32 {
        canary_cohort.insert(format!("ep-canary-{idx:02}"));
    }
    let mut broad_cohort = BTreeSet::new();
    broad_cohort.insert(String::from("ep-broad-01"));

    let canary_digest = compute_cohort_digest(&canary_cohort)?;
    let broad_digest = compute_cohort_digest(&broad_cohort)?;

    let mut artifacts = BTreeSet::new();
    artifacts.insert(String::from("openssl-3.0.14"));

    let mut campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-openssl-rollout"),
        revision: 1,
        tenant_id: tenant_id.clone(),
        catalog_snapshot_id: String::from("cat-2026-12-15"),
        artifact_ids: artifacts,
        content_digest,
        recovery_plan: recovery.clone(),
        ring_specs: vec![
            RingBuildSpec {
                template: canary_template.clone(),
                wave_cohorts: vec![(canary_cohort, canary_digest)],
            },
            RingBuildSpec {
                template: prod_template,
                wave_cohorts: vec![(broad_cohort, broad_digest)],
            },
        ],
        strict_stop: true,
        now_secs,
    })?;

    // Mutating the source template afterward never mutates the instantiated campaign.
    canary_template.name = String::from("mutated-after-creation");
    assert_eq!(campaign.rings()[0].name(), "canary");

    let mut ledger = EndpointExecutionLedger::new();
    campaign.activate_in_ledger(&mut ledger)?;
    assert_eq!(campaign.state(), CampaignState::Active);
    assert_eq!(campaign.rings()[0].state(), RingState::Active);

    // Endpoint admission enforces active-wave membership, window revision/digest/scope, fit,
    // environment, power, and clinical/OT safety.
    let cluster_env = ExecutionEnvironment::ClusterMember {
        cluster_id: String::from("ha-db-cluster"),
        healthy_peers_remaining: 2,
        min_healthy_peers: 2,
        drain_verified: true,
    };
    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let safe_input = SafetyEvaluationInput {
        criticality: DeviceCriticality::Standard,
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        vendor_action_supported: true,
        override_present: false,
        override_valid_and_in_scope: false,
        active_use: SafetyValue::Safe,
        patient_in_care: SafetyValue::Safe,
        service_health: SafetyValue::Safe,
        redundancy: SafetyValue::Safe,
        redundancy_reservation_leaves_healthy_member: true,
        additional_sources_verified: true,
        execution_gates_satisfied: true,
    };

    let admitted = campaign.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant_id.clone(),
            endpoint_id: "ep-canary-01",
            idempotency_key: "idem-1",
            endpoint_scopes: &endpoint_scopes,
            lease_epoch: campaign.epoch(),
            lease_revision: campaign.revision(),
            lease_content_digest: campaign.content_digest(),
            endpoint_online: true,
            now_secs,
            start_utc_secs: window_start + 60,
            max_duration_secs: 600,
            safe_stop_margin_secs: 300,
            window_registry: &window_registry,
            candidate_recovery_plan: &recovery,
            environment: &cluster_env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safe_input,
        },
    )?;
    assert_eq!(admitted.tenant_id(), &tenant_id);
    assert_eq!(admitted.campaign_id(), campaign.campaign_id());
    assert_eq!(admitted.campaign_revision(), campaign.revision());
    assert_eq!(admitted.content_digest(), campaign.content_digest());
    assert_eq!(admitted.endpoint_id(), "ep-canary-01");
    assert_eq!(admitted.idempotency_key(), "idem-1");
    assert_eq!(admitted.campaign_epoch(), campaign.epoch());
    assert_eq!(admitted.window_revision_id(), "win-rev-1");
    assert_eq!(admitted.window_registry_digest(), window_registry_digest);
    assert_eq!(admitted.window(), win_a.interval);
    assert_eq!(admitted.issued_at_secs(), now_secs);
    assert_eq!(admitted.not_before_secs(), window_start + 60);
    assert_eq!(admitted.not_after_secs(), window_start + 7_200 - 900);

    // Clinical veto blocks admission even when window, power, and cluster checks pass.
    let vetoed_input = SafetyEvaluationInput {
        patient_in_care: SafetyValue::Unsafe,
        override_present: true,
        override_valid_and_in_scope: true,
        ..safe_input
    };
    let denied = campaign.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant_id.clone(),
            endpoint_id: "ep-canary-01",
            idempotency_key: "idem-1",
            endpoint_scopes: &endpoint_scopes,
            lease_epoch: campaign.epoch(),
            lease_revision: campaign.revision(),
            lease_content_digest: campaign.content_digest(),
            endpoint_online: true,
            now_secs,
            start_utc_secs: window_start + 60,
            max_duration_secs: 600,
            safe_stop_margin_secs: 300,
            window_registry: &window_registry,
            candidate_recovery_plan: &recovery,
            environment: &cluster_env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &vetoed_input,
        },
    );
    assert_eq!(
        denied,
        Err(PatchError::DeviceSafetyDenied {
            decision: SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PatientInCareVeto,
            },
        })
    );

    // Non-persistent VDI must be rejected for in-place patching even when in the active cohort.
    let vdi_denied = campaign.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant_id.clone(),
            endpoint_id: "ep-canary-02",
            idempotency_key: "idem-vdi",
            endpoint_scopes: &endpoint_scopes,
            lease_epoch: campaign.epoch(),
            lease_revision: campaign.revision(),
            lease_content_digest: campaign.content_digest(),
            endpoint_online: true,
            now_secs,
            start_utc_secs: window_start + 60,
            max_duration_secs: 600,
            safe_stop_margin_secs: 300,
            window_registry: &window_registry,
            candidate_recovery_plan: &recovery,
            environment: &ExecutionEnvironment::NonPersistentVdi,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safe_input,
        },
    );
    assert_eq!(
        vdi_denied,
        Err(PatchError::ImmutableWorkloadRequiresImageRoll)
    );

    // Endpoint outside the active wave's pinned cohort is rejected.
    let outside_cohort = campaign.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant_id.clone(),
            endpoint_id: "ep-broad-01",
            idempotency_key: "idem-outside",
            endpoint_scopes: &endpoint_scopes,
            lease_epoch: campaign.epoch(),
            lease_revision: campaign.revision(),
            lease_content_digest: campaign.content_digest(),
            endpoint_online: true,
            now_secs,
            start_utc_secs: window_start + 60,
            max_duration_secs: 600,
            safe_stop_margin_secs: 300,
            window_registry: &window_registry,
            candidate_recovery_plan: &recovery,
            environment: &cluster_env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safe_input,
        },
    );
    assert!(matches!(
        outside_cohort,
        Err(PatchError::EndpointNotInActiveCohort { .. })
    ));

    // Zero duration and zero margin are valid; negative duration or margin individually fail closed.
    campaign.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant_id.clone(),
            endpoint_id: "ep-canary-01",
            idempotency_key: "idem-zero",
            endpoint_scopes: &endpoint_scopes,
            lease_epoch: campaign.epoch(),
            lease_revision: campaign.revision(),
            lease_content_digest: campaign.content_digest(),
            endpoint_online: true,
            now_secs,
            start_utc_secs: window_start + 60,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &window_registry,
            candidate_recovery_plan: &recovery,
            environment: &cluster_env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safe_input,
        },
    )?;
    assert_eq!(
        campaign.admit_endpoint_execution_in_ledger(
            &ledger,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: "ep-canary-01",
                idempotency_key: "idem-neg-dur",
                endpoint_scopes: &endpoint_scopes,
                lease_epoch: campaign.epoch(),
                lease_revision: campaign.revision(),
                lease_content_digest: campaign.content_digest(),
                endpoint_online: true,
                now_secs,
                start_utc_secs: window_start + 60,
                max_duration_secs: -1,
                safe_stop_margin_secs: 0,
                window_registry: &window_registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::NonPersistentVdi,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &safe_input,
            },
        ),
        Err(PatchError::Window(WindowError::NegativeDuration))
    );
    assert_eq!(
        campaign.admit_endpoint_execution_in_ledger(
            &ledger,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: "ep-canary-01",
                idempotency_key: "idem-neg-margin",
                endpoint_scopes: &endpoint_scopes,
                lease_epoch: campaign.epoch(),
                lease_revision: campaign.revision(),
                lease_content_digest: campaign.content_digest(),
                endpoint_online: true,
                now_secs,
                start_utc_secs: window_start + 60,
                max_duration_secs: 0,
                safe_stop_margin_secs: -1,
                window_registry: &window_registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::NonPersistentVdi,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &safe_input,
            },
        ),
        Err(PatchError::Window(WindowError::NegativeDuration))
    );

    // Reboot deadline evaluation obeys active hours, deferrals, grace period, and hard deadline.
    let reboot_policy = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 8,
            end_hour: 18,
        },
        max_user_deferrals: 2,
        grace_period_secs: 1_800,
        deadline_utc_secs: now_secs + 10_000,
        expedite: false,
    };
    assert_eq!(
        evaluate_reboot_action(&reboot_policy, now_secs, 14, 0, true)?,
        RebootAction::DeferAllowed {
            remaining_deferrals: 1,
        }
    );
    assert_eq!(
        evaluate_reboot_action(&reboot_policy, now_secs + 9_000, 14, 0, true)?,
        RebootAction::GracePeriodWarning {
            remaining_secs: 1_000,
        }
    );
    assert_eq!(
        evaluate_reboot_action(&reboot_policy, now_secs + 10_000, 14, 0, true)?,
        RebootAction::ForceRebootAtDeadline
    );

    let admit_ep = |camp: &CampaignRevision,
                    l: &EndpointExecutionLedger,
                    ep: &str,
                    idem: &str|
     -> Result<EndpointAdmissionTicket, PatchError> {
        camp.admit_endpoint_execution_in_ledger(
            l,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: ep,
                idempotency_key: idem,
                endpoint_scopes: &endpoint_scopes,
                lease_epoch: camp.epoch(),
                lease_revision: camp.revision(),
                lease_content_digest: camp.content_digest(),
                endpoint_online: true,
                now_secs,
                start_utc_secs: window_start + 60,
                max_duration_secs: 600,
                safe_stop_margin_secs: 300,
                window_registry: &window_registry,
                candidate_recovery_plan: &recovery,
                environment: &cluster_env,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &safe_input,
            },
        )
    };
    let dispatch_now = window_start + 60;

    // At-least-once ledger deduplication and verified Evidence 0.2 + OCSF 2003 emission.
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-01",
            "idem-1",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Queued,
            Some(admitted),
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-01",
            "idem-1",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Queued,
            Some(admit_ep(&campaign, &ledger, "ep-canary-01", "idem-1")?),
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-01",
            "idem-1",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Dispatched,
            Some(admit_ep(&campaign, &ledger, "ep-canary-01", "idem-1")?),
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-01",
            "idem-1",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Applying,
            Some(admit_ep(&campaign, &ledger, "ep-canary-01", "idem-1")?),
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-01",
            "idem-1",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::VerifiedSucceeded,
            None,
        )?,
        DeliveryOutcome::Transitioned
    );

    let rec = ledger
        .get(
            &tenant_id,
            campaign.campaign_id(),
            campaign.revision(),
            content_digest,
            "ep-canary-01",
            "idem-1",
        )
        .cloned()
        .ok_or("missing execution record")?;
    let engine_signer = principal("svc:patch-engine")?;
    let engine_keys = signer_keys("patch-engine", 0x60);
    let engine_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &engine_signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &engine_keys,
    }];
    let policy_digest = Sha256Digest::from_bytes([0x66; 32]);
    let ev_metadata = ComplianceEvidenceMetadata {
        record_id: "ev-patch-canary-01",
        signer_id: &engine_signer,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-15T10:00:00Z",
        framework: "CIS",
        framework_version: "8.0",
        control_id: "CIS-7.4",
    };
    let ev_signing_payload = build_patch_compliance_evidence_signing_payload(
        &rec,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        &ev_metadata,
    )?;
    let ev_env = sign_envelope(SignatureDomain::Evidence, ev_signing_payload, &engine_keys)?;

    let emitted =
        emit_patch_compliance_evidence(&rec, &ev_metadata, &ev_env, &engine_auth, &crypto)?;
    assert_eq!(emitted.evidence().record_id(), "ev-patch-canary-01");
    assert_eq!(emitted.ocsf_projection().manifest.class_uid, Some(2003));
    assert!(emitted.ocsf_projection().event.is_some());
    assert_eq!(emitted.policy_decision().warning(), None);
    assert_eq!(
        emitted.policy_decision().profile,
        CryptoProfile::HybridDefenseInDepth
    );

    // Ring promotion gate soak -> promote derives counts authoritatively from the ledger and
    // unlocks the broad ring once 19/20 canary endpoints succeed (with 1 offline).
    for idx in 2..=19u32 {
        let ep = format!("ep-canary-{idx:02}");
        let idem = format!("idem-{idx:02}");
        let ticket = admit_ep(&campaign, &ledger, &ep, &idem)?;
        ledger.record_delivery(
            &campaign,
            &ep,
            &idem,
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Queued,
            Some(ticket),
        )?;
        let ticket = admit_ep(&campaign, &ledger, &ep, &idem)?;
        ledger.record_delivery(
            &campaign,
            &ep,
            &idem,
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Dispatched,
            Some(ticket),
        )?;
        let ticket = admit_ep(&campaign, &ledger, &ep, &idem)?;
        ledger.record_delivery(
            &campaign,
            &ep,
            &idem,
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Applying,
            Some(ticket),
        )?;
        ledger.record_delivery(
            &campaign,
            &ep,
            &idem,
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::VerifiedSucceeded,
            None,
        )?;
    }
    let mut canary_connectivity = BTreeMap::new();
    canary_connectivity.insert(
        String::from("ep-canary-20"),
        UnstartedEndpointStatus::Offline,
    );
    let healthy = [HealthSignalObservation {
        signal_id: "canary-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: now_secs,
    }];
    let eval_soak = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        now_secs,
        &healthy,
        &canary_connectivity,
        "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    )?;
    assert!(matches!(eval_soak.decision, GateDecision::Soaking { .. }));
    assert_eq!(campaign.rings()[0].state(), RingState::Soaking);

    let healthy_post_soak = [HealthSignalObservation {
        signal_id: "canary-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: now_secs + 300,
    }];
    let eval_promote = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        now_secs + 300,
        &healthy_post_soak,
        &canary_connectivity,
        "b1c2d3e4f5061728394a5b6c7d8e9f01",
    )?;
    assert!(matches!(
        eval_promote.decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(campaign.rings()[0].state(), RingState::Promoted);
    assert_eq!(campaign.active_ring_index(), 1);
    assert_eq!(campaign.rings()[1].state(), RingState::Active);

    // Already-promoted ring-0 endpoints must be rejected when ring-1 is active; queue an
    // active ring-1 member (`ep-broad-01`) before pausing so post-pause dispatch gating is verified.
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-canary-02",
            "idem-stale-ring",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Queued,
            None,
        ),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-canary-02"),
        })
    );
    let broad_ticket = admit_ep(&campaign, &ledger, "ep-broad-01", "idem-epoch-advance")?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-broad-01",
            "idem-epoch-advance",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Queued,
            Some(broad_ticket),
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // Pause advances epoch and verifies disconnected pause receipt vs lease expiry.
    let pause_nonce = String::from("9f8e7d6c5b4a39281726354453627180");
    let new_epoch = campaign.pause_in_ledger(&mut ledger, now_secs + 600, pause_nonce.clone())?;
    assert_eq!(new_epoch, 2);
    assert!(!campaign.can_issue_or_renew_lease_in_ledger(&ledger, 1));
    assert!(!campaign.can_issue_or_renew_lease_in_ledger(&ledger, 2));

    let agent_signer = principal("agent:ep-broad-01")?;
    let agent_keys = signer_keys("ep-broad-01", 0x70);
    let agent_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &agent_signer,
        purpose: SignerPurpose::PauseReceipt,
        trusted_keys: &agent_keys,
    }];
    let pending = campaign.effective_pause_status_in_ledger(
        &ledger,
        &PauseConfirmationInput {
            endpoint_id: "ep-broad-01",
            expected_endpoint_signer: &agent_signer,
            receipt: None,
            lease_expires_at_secs: now_secs + 600,
            clock_uncertainty_secs: 30,
            now_secs: now_secs + 620,
        },
    )?;
    assert_eq!(pending, EffectivePauseStatus::PendingDisconnectConfirmation);

    let receipt_raw = PauseReceipt {
        tenant_id: tenant_id.clone(),
        campaign_id: campaign.campaign_id().to_owned(),
        campaign_revision: campaign.revision(),
        content_digest: campaign.content_digest(),
        endpoint_id: String::from("ep-broad-01"),
        campaign_epoch: new_epoch,
        signer_id: agent_signer.clone(),
        issued_at_secs: now_secs + 610,
        nonce: pause_nonce,
    };
    let receipt_env = sign_envelope(
        SignatureDomain::PatchPauseReceipt,
        encode_pause_receipt_payload(&receipt_raw)?,
        &agent_keys,
    )?;
    let receipt = VerifiedPauseReceipt::verify(receipt_raw, &receipt_env, &agent_auth, &crypto)?;

    assert_eq!(
        campaign.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-broad-01",
                expected_endpoint_signer: &agent_signer,
                receipt: Some(&receipt),
                lease_expires_at_secs: now_secs + 600,
                clock_uncertainty_secs: 30,
                now_secs: now_secs + 620,
            },
        )?,
        EffectivePauseStatus::ConfirmedByReceipt
    );
    assert_eq!(
        campaign.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-broad-01",
                expected_endpoint_signer: &agent_signer,
                receipt: None,
                lease_expires_at_secs: now_secs + 600,
                clock_uncertainty_secs: 30,
                now_secs: now_secs + 630,
            },
        )?,
        EffectivePauseStatus::ConfirmedByLeaseExpiry
    );

    // Evidence metadata fields fail closed individually when blank.
    for (rid, ts, fw, fw_ver, ctrl) in [
        (" ", "2026-12-15T10:00:00Z", "CIS", "8.0", "CIS-7.4"),
        ("ev-id", " ", "CIS", "8.0", "CIS-7.4"),
        ("ev-id", "2026-12-15T10:00:00Z", " ", "8.0", "CIS-7.4"),
        ("ev-id", "2026-12-15T10:00:00Z", "CIS", " ", "CIS-7.4"),
        ("ev-id", "2026-12-15T10:00:00Z", "CIS", "8.0", " "),
    ] {
        let err = build_patch_compliance_evidence_signing_payload(
            &rec,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &ComplianceEvidenceMetadata {
                record_id: rid,
                signer_id: &engine_signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: ts,
                framework: fw,
                framework_version: fw_ver,
                control_id: ctrl,
            },
        );
        assert_eq!(
            err,
            Err(PatchError::InvalidField {
                field: "evidence_metadata",
            })
        );
    }

    // Forward dispatch is refused while paused, then allowed once reactivated on the current epoch.
    assert!(matches!(
        ledger.record_delivery(
            &campaign,
            "ep-broad-01",
            "idem-epoch-advance",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Dispatched,
            None,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    campaign.activate_in_ledger(&mut ledger)?;
    let broad_resume_ticket = admit_ep(&campaign, &ledger, "ep-broad-01", "idem-epoch-advance")?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-broad-01",
            "idem-epoch-advance",
            campaign.epoch(),
            dispatch_now,
            EndpointExecutionState::Dispatched,
            Some(broad_resume_ticket),
        )?,
        DeliveryOutcome::Transitioned
    );

    Ok(())
}

#[test]
fn catalog_canonical_fields_waiver_disjointness_and_eligibility_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let tenant_id = TenantId::from_bytes([0x51; 16]);
    let other_tenant = TenantId::from_bytes([0x52; 16]);
    let published_at = 1_765_800_000i64;
    let now_immature = published_at + 1_200;
    let now_mature = published_at + 100_000;
    let signer = principal("svc:catalog-signer")?;
    let signer_keyset = signer_keys("catalog-signer", 0x15);
    let signer_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &signer_keyset,
    }];

    // Distinct UpdateKind and UpdateSeverity variants must produce distinct canonical digests.
    let mut kind_digests = BTreeSet::new();
    for kind in [
        UpdateKind::OsPackage,
        UpdateKind::ThirdPartyApp,
        UpdateKind::Firmware,
        UpdateKind::Driver,
        UpdateKind::SecurityDefinition,
    ] {
        let mut snap = build_snapshot(&tenant_id, published_at, signer.clone())?;
        if let Some(entry) = snap.artifacts.get_mut("openssl-3.0.14") {
            entry.kind = kind;
        }
        kind_digests.insert(compute_catalog_snapshot_digest(&snap)?);
    }
    assert_eq!(kind_digests.len(), 5);

    let mut severity_digests = BTreeSet::new();
    for severity in [
        UpdateSeverity::Critical,
        UpdateSeverity::Important,
        UpdateSeverity::Moderate,
        UpdateSeverity::Low,
    ] {
        let mut snap = build_snapshot(&tenant_id, published_at, signer.clone())?;
        if let Some(entry) = snap.artifacts.get_mut("openssl-3.0.14") {
            entry.severity = severity;
        }
        severity_digests.insert(compute_catalog_snapshot_digest(&snap)?);
    }
    assert_eq!(severity_digests.len(), 4);

    // Blank dependency or supersedes entries fail structural validation individually.
    let mut blank_dep = build_snapshot(&tenant_id, published_at, signer.clone())?;
    if let Some(entry) = blank_dep.artifacts.get_mut("openssl-3.0.14") {
        entry.dependencies = vec![String::from("  ")];
    }
    assert_eq!(
        blank_dep.validate_structure(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    let mut blank_sup = build_snapshot(&tenant_id, published_at, signer.clone())?;
    if let Some(entry) = blank_sup.artifacts.get_mut("openssl-3.0.14") {
        entry.supersedes = vec![String::from("\t")];
    }
    assert_eq!(
        blank_sup.validate_structure(),
        Err(PatchError::InvalidField {
            field: "artifact_entry",
        })
    );

    // Waiver validation rejects blank artifact_id and rejects overlapping key_id OR public_key.
    let approver_a = principal("user:waiver-a")?;
    let approver_b = principal("user:waiver-b")?;
    let keys_a = signer_keys("waiver-a", 0x31);
    let keys_b = signer_keys("waiver-b", 0x41);
    let auth_disjoint = [
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_b,
        },
    ];
    let dummy_env = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        b"dummy".to_vec(),
        &keys_a,
    )?;
    let blank_waiver_art = EmergencyAgeWaiver {
        tenant_id: tenant_id.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("cat-dep-boundary"),
        catalog_digest: Sha256Digest::from_bytes([0x01; 32]),
        artifact_id: String::from("   "),
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("urgent fix"),
        issued_at_secs: now_immature - 60,
        expires_at_secs: now_immature + 3_600,
    };
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(
            blank_waiver_art,
            &dummy_env,
            &dummy_env,
            &auth_disjoint,
            &crypto,
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    // Build a snapshot with root-pkg depending on immature dep-pkg.
    let mut os = BTreeSet::new();
    os.insert(String::from("linux-debian"));
    let dep_art = ArtifactEntry {
        artifact_id: String::from("dep-pkg"),
        name: String::from("dep"),
        version: String::from("1.0.0"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Important,
        content_digest: Sha256Digest::from_bytes([0x21; 32]),
        published_at_secs: published_at,
        release_age_policy_secs: 86_400,
        requires_reboot: false,
        applicable_os_families: os.clone(),
        dependencies: vec![],
        supersedes: vec![],
        revoked: false,
    };
    let root_art = ArtifactEntry {
        artifact_id: String::from("root-pkg"),
        name: String::from("root"),
        version: String::from("2.0.0"),
        kind: UpdateKind::OsPackage,
        severity: UpdateSeverity::Critical,
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        published_at_secs: published_at,
        release_age_policy_secs: 86_400,
        requires_reboot: false,
        applicable_os_families: os,
        dependencies: vec![String::from("dep-pkg")],
        supersedes: vec![],
        revoked: false,
    };
    let mut dep_artifacts = BTreeMap::new();
    dep_artifacts.insert(dep_art.artifact_id.clone(), dep_art);
    dep_artifacts.insert(root_art.artifact_id.clone(), root_art);
    let mut dep_snap = CatalogSnapshot {
        snapshot_id: String::from("cat-dep-boundary"),
        tenant_id: tenant_id.clone(),
        catalog_sequence: 1,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: published_at,
        expires_at_secs: published_at + 30 * 86_400,
        signer_id: signer.clone(),
        metadata_source: String::from("airgap-bundle"),
        artifacts: dep_artifacts,
    };
    dep_snap.catalog_digest = compute_catalog_snapshot_digest(&dep_snap)?;
    let dep_snap_digest = dep_snap.catalog_digest;
    let dep_snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&dep_snap)?,
        &signer_keyset,
    )?;
    let verified_dep_snap =
        VerifiedCatalogSnapshot::verify(dep_snap, &dep_snap_env, &signer_auth, &crypto)?;

    let base_waiver = EmergencyAgeWaiver {
        tenant_id: tenant_id.clone(),
        channel_id: String::from("prod"),
        snapshot_id: String::from("cat-dep-boundary"),
        catalog_digest: dep_snap_digest,
        artifact_id: String::from("root-pkg"),
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        approver_a: approver_a.clone(),
        approver_b: approver_b.clone(),
        justification: String::from("urgent fix"),
        issued_at_secs: now_immature - 60,
        expires_at_secs: now_immature + 3_600,
    };
    let base_waiver_payload = encode_emergency_waiver_payload(&base_waiver)?;
    let env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        base_waiver_payload.clone(),
        &keys_a,
    )?;
    let mut same_key_id_diff_pk = keys_b.clone();
    same_key_id_diff_pk[0].key_id = keys_a[0].key_id.clone();
    let env_same_id = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        base_waiver_payload.clone(),
        &same_key_id_diff_pk,
    )?;
    let auth_same_id = [
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &same_key_id_diff_pk,
        },
    ];
    // Invalid envelopes must fail cryptographically before key-disjointness checks run.
    assert_eq!(
        VerifiedEmergencyAgeWaiver::verify(
            base_waiver.clone(),
            &dummy_env,
            &dummy_env,
            &auth_same_id,
            &crypto,
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(
            base_waiver.clone(),
            &env_a,
            &env_same_id,
            &auth_same_id,
            &crypto,
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let mut diff_key_id_same_pk = keys_b.clone();
    diff_key_id_same_pk[0].public_key = keys_a[0].public_key.clone();
    let env_same_pk = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        base_waiver_payload,
        &diff_key_id_same_pk,
    )?;
    let auth_same_pk = [
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_a,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &keys_a,
        },
        AuthorizedSigner {
            tenant_id: &tenant_id,
            principal_id: &approver_b,
            purpose: SignerPurpose::EmergencyAgeWaiver,
            trusted_keys: &diff_key_id_same_pk,
        },
    ];
    assert_eq!(
        VerifiedEmergencyAgeWaiver::verify(
            base_waiver.clone(),
            &dummy_env,
            &dummy_env,
            &auth_same_pk,
            &crypto,
        ),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    assert!(matches!(
        VerifiedEmergencyAgeWaiver::verify(
            base_waiver.clone(),
            &env_a,
            &env_same_pk,
            &auth_same_pk,
            &crypto,
        ),
        Err(PatchError::InvalidEmergencyWaiver { .. })
    ));

    let mut channels = BTreeMap::new();
    channels.insert(
        String::from("prod"),
        ReleaseChannel::new("prod", tenant_id.clone(), 86_400)?,
    );
    promote_channel_pointer(&mut channels, "prod", &verified_dep_snap, now_mature, &[])?;
    let endpoint = EndpointPatchProfile {
        tenant_id: tenant_id.clone(),
        target_scope: String::from("ou/servers"),
        os_family: String::from("linux-debian"),
        installed_artifacts: BTreeSet::new(),
    };

    // Single-sided tenant mismatches fail closed for both channel and endpoint.
    let mut bad_channels = BTreeMap::new();
    bad_channels.insert(
        String::from("prod"),
        ReleaseChannel::new("prod", other_tenant.clone(), 86_400)?,
    );
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_dep_snap,
            &bad_channels,
            "prod",
            &endpoint,
            "root-pkg",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: now_mature,
            },
        ),
        Err(PatchError::TenantMismatch)
    );
    let mut bad_endpoint = endpoint.clone();
    bad_endpoint.tenant_id = other_tenant;
    assert_eq!(
        evaluate_patch_eligibility(
            &verified_dep_snap,
            &channels,
            "prod",
            &bad_endpoint,
            "root-pkg",
            &PatchEligibilityContext {
                rules: &[],
                decisions: &[],
                waivers: &[],
                now_secs: now_mature,
            },
        ),
        Err(PatchError::TenantMismatch)
    );

    // Root-scoped emergency waiver unblocks root-pkg, does NOT apply to immature dep-pkg,
    // and reports BlockedByInadmissibleDependency(BlockedByReleaseAge) rather than waiver mismatch.
    let waiver_payload = encode_emergency_waiver_payload(&base_waiver)?;
    let waiver_env_a = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        waiver_payload.clone(),
        &keys_a,
    )?;
    let waiver_env_b = sign_envelope(
        SignatureDomain::PatchEmergencyAgeWaiver,
        waiver_payload,
        &keys_b,
    )?;
    let verified_waiver = VerifiedEmergencyAgeWaiver::verify(
        base_waiver,
        &waiver_env_a,
        &waiver_env_b,
        &auth_disjoint,
        &crypto,
    )?;
    let dep_report = evaluate_patch_eligibility(
        &verified_dep_snap,
        &channels,
        "prod",
        &endpoint,
        "root-pkg",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[],
            waivers: std::slice::from_ref(&verified_waiver),
            now_secs: now_immature,
        },
    )?;
    assert_eq!(
        dep_report.installability,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: String::from("dep-pkg"),
            root_cause_artifact_id: String::from("dep-pkg"),
            root_cause_kind: DependencyBlockKind::BlockedByReleaseAge {
                observed_age_secs: 1_200,
                required_age_secs: 86_400,
            },
        }
    );

    // Decision-not-to-patch matching another scope or already expired does not defer eligibility.
    let ciso = principal("user:ciso-boundary")?;
    let ciso_keys = signer_keys("ciso-boundary", 0x55);
    let ciso_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &ciso,
        purpose: SignerPurpose::DecisionNotToPatch,
        trusted_keys: &ciso_keys,
    }];
    let other_scope_raw = DecisionNotToPatch {
        decision_id: String::from("dntp-other-scope"),
        tenant_id: tenant_id.clone(),
        artifact_id: String::from("root-pkg"),
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        target_scope: String::from("ou/workstations"),
        owner: ciso.clone(),
        justification: String::from("scoped elsewhere"),
        compensating_controls: String::from("network-segmentation"),
        issued_at_secs: now_mature - 3_600,
        expires_at_secs: now_mature + 3_600,
    };
    let other_scope_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        encode_decision_not_to_patch_payload(&other_scope_raw)?,
        &ciso_keys,
    )?;
    let other_scope_decision =
        VerifiedDecisionNotToPatch::verify(other_scope_raw, &other_scope_env, &ciso_auth, &crypto)?;

    let expired_raw = DecisionNotToPatch {
        decision_id: String::from("dntp-expired"),
        tenant_id: tenant_id.clone(),
        artifact_id: String::from("root-pkg"),
        content_digest: Sha256Digest::from_bytes([0x22; 32]),
        target_scope: String::from("ou/servers"),
        owner: ciso.clone(),
        justification: String::from("expired deferral"),
        compensating_controls: String::from("waf-rule"),
        issued_at_secs: now_mature - 3_600,
        expires_at_secs: now_mature,
    };
    let expired_env = sign_envelope(
        SignatureDomain::PatchDecisionNotToPatch,
        encode_decision_not_to_patch_payload(&expired_raw)?,
        &ciso_keys,
    )?;
    let expired_decision =
        VerifiedDecisionNotToPatch::verify(expired_raw, &expired_env, &ciso_auth, &crypto)?;

    let unaffected = evaluate_patch_eligibility(
        &verified_dep_snap,
        &channels,
        "prod",
        &endpoint,
        "root-pkg",
        &PatchEligibilityContext {
            rules: &[],
            decisions: &[other_scope_decision, expired_decision],
            waivers: &[],
            now_secs: now_mature,
        },
    )?;
    assert_eq!(unaffected.applicability, ApplicabilityStatus::Applicable);
    assert_eq!(unaffected.installability, InstallabilityStatus::Installable);

    Ok(())
}

#[test]
fn end_to_end_large_cycle_rejection_scope_tampering_backdating_ledger_and_stale_fail_halt()
-> Result<(), Box<dyn std::error::Error>> {
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let tenant_id = TenantId::from_bytes([0x88; 16]);
    let other_tenant = TenantId::from_bytes([0x89; 16]);
    let published_at = 1_765_800_000i64;
    let signer = principal("svc:catalog-cycle-test")?;
    let signer_keyset = signer_keys("catalog-cycle-test", 0x91);
    let signer_auth = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &signer_keyset,
    }];

    // A 4,096-node dependency cycle cannot bypass depth validation and never overflows the stack.
    let os = BTreeSet::from([String::from("linux-debian")]);
    let mut big_cycle_artifacts = BTreeMap::new();
    for idx in 0..4_096usize {
        let next = (idx + 1) % 4_096;
        let id = format!("pkg-{idx:04}");
        let mut digest_bytes = [0u8; 32];
        let idx_bytes = idx.to_be_bytes();
        digest_bytes[..idx_bytes.len()].copy_from_slice(&idx_bytes);
        big_cycle_artifacts.insert(
            id.clone(),
            ArtifactEntry {
                artifact_id: id,
                name: format!("pkg-{idx:04}"),
                version: String::from("1.0.0"),
                kind: UpdateKind::OsPackage,
                severity: UpdateSeverity::Low,
                content_digest: Sha256Digest::from_bytes(digest_bytes),
                published_at_secs: published_at,
                release_age_policy_secs: 0,
                requires_reboot: false,
                applicable_os_families: os.clone(),
                dependencies: vec![format!("pkg-{next:04}")],
                supersedes: vec![],
                revoked: false,
            },
        );
    }
    let mut big_cycle_snap = CatalogSnapshot {
        snapshot_id: String::from("cat-big-cycle"),
        tenant_id: tenant_id.clone(),
        catalog_sequence: 1,
        catalog_digest: Sha256Digest::from_bytes([0u8; 32]),
        created_at_secs: published_at,
        expires_at_secs: published_at + 7 * 86_400,
        signer_id: signer.clone(),
        metadata_source: String::from("airgap-bundle"),
        artifacts: big_cycle_artifacts,
    };
    big_cycle_snap.catalog_digest = compute_catalog_snapshot_digest(&big_cycle_snap)?;
    let big_cycle_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&big_cycle_snap)?,
        &signer_keyset,
    )?;
    assert!(matches!(
        VerifiedCatalogSnapshot::verify(big_cycle_snap, &big_cycle_env, &signer_auth, &crypto),
        Err(PatchError::CatalogDependencyLimitExceeded { .. })
    ));

    // Omitted ICU group scope, passive safety classification, and backdated start are refused.
    let now_secs = published_at + 10_000;
    let content_digest = Sha256Digest::from_bytes([0xAB; 32]);
    let recovery = RecoveryPlan {
        class: RecoveryClass::Compensation,
        mechanism: MechanismGuarantee::PackageBestEffort,
        support_profile_id: String::from("linux-server-x86_64"),
        reversal_fixture: None,
        max_fixture_age_secs: None,
        uninstall_window_expires_at_secs: None,
        operator_instructions: String::from("Apply corrective forward package."),
    };
    let full_scopes = BTreeSet::from([
        String::from("site:hospital-east"),
        String::from("group:icu"),
    ]);
    let omitted_icu_scopes = BTreeSet::from([String::from("site:hospital-east")]);
    let win_site = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant_id.clone(),
            target_scope: String::from("site:hospital-east"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x44; 32]),
        interval: WindowInterval::new(now_secs - 3_600, now_secs + 7_200)?,
    };
    let win_icu = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant_id.clone(),
            target_scope: String::from("group:icu"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x45; 32]),
        interval: WindowInterval::new(now_secs + 1_000, now_secs + 2_000)?,
    };
    let mut memberships = BTreeMap::new();
    memberships.insert(String::from("ep-icu-01"), full_scopes.clone());
    memberships.insert(String::from("ep-icu-02"), full_scopes.clone());
    let registry = MaintenanceWindowRegistry {
        tenant_id: tenant_id.clone(),
        window_revision_id: String::from("win-icu-1"),
        windows: vec![win_site, win_icu],
        endpoint_scope_memberships: memberships,
        pinned_timezone_digests: BTreeMap::new(),
    };
    let reg_digest = compute_window_registry_digest(&registry)?;

    let gate_policy = GatePolicy {
        min_success_rate: RationalThreshold::new(90, 100)?,
        max_failure_rate: Some(RationalThreshold::new(10, 100)?),
        minimum_sample: 2,
        required_soak_secs: 300,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal::new("icu-health", 600)],
    };
    let cohort = BTreeSet::from([String::from("ep-icu-01"), String::from("ep-icu-02")]);
    let cohort_digest = compute_cohort_digest(&cohort)?;
    let mut campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-icu-hardening"),
        revision: 1,
        tenant_id: tenant_id.clone(),
        catalog_snapshot_id: String::from("cat-2026-12-15"),
        artifact_ids: BTreeSet::from([String::from("openssl-3.0.14")]),
        content_digest,
        recovery_plan: recovery.clone(),
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("icu-canary"),
                gate_policy,
                default_window_revision_id: String::from("win-icu-1"),
                default_window_registry_digest: reg_digest,
            },
            wave_cohorts: vec![(cohort, cohort_digest)],
        }],
        strict_stop: true,
        now_secs,
    })?;
    let mut ledger = EndpointExecutionLedger::with_capacity_limits(4, 2)?;
    campaign.activate_in_ledger(&mut ledger)?;

    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let intrusive_safe = SafetyEvaluationInput {
        criticality: DeviceCriticality::Standard,
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        vendor_action_supported: true,
        override_present: false,
        override_valid_and_in_scope: false,
        active_use: SafetyValue::Safe,
        patient_in_care: SafetyValue::Safe,
        service_health: SafetyValue::Safe,
        redundancy: SafetyValue::Safe,
        redundancy_reservation_leaves_healthy_member: true,
        additional_sources_verified: true,
        execution_gates_satisfied: true,
    };

    // Omitting `group:icu` from caller-supplied scopes is refused against the pinned registry.
    assert_eq!(
        campaign.admit_endpoint_execution_in_ledger(
            &ledger,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: "ep-icu-01",
                idempotency_key: "idem-icu-omit",
                endpoint_scopes: &omitted_icu_scopes,
                lease_epoch: campaign.epoch(),
                lease_revision: campaign.revision(),
                lease_content_digest: campaign.content_digest(),
                endpoint_online: true,
                now_secs: now_secs + 1_100,
                start_utc_secs: now_secs + 1_100,
                max_duration_secs: 300,
                safe_stop_margin_secs: 100,
                window_registry: &registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::PersistentHost,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &intrusive_safe,
            },
        ),
        Err(PatchError::EndpointScopeMembershipMismatch)
    );

    // Passive safety classification is refused even if all other predicates look safe.
    let passive_input = SafetyEvaluationInput {
        intrusion: ActionIntrusion::PassiveObserve,
        ..intrusive_safe
    };
    assert_eq!(
        campaign.admit_endpoint_execution_in_ledger(
            &ledger,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: "ep-icu-01",
                idempotency_key: "idem-icu-passive",
                endpoint_scopes: &full_scopes,
                lease_epoch: campaign.epoch(),
                lease_revision: campaign.revision(),
                lease_content_digest: campaign.content_digest(),
                endpoint_online: true,
                now_secs: now_secs + 1_100,
                start_utc_secs: now_secs + 1_100,
                max_duration_secs: 300,
                safe_stop_margin_secs: 100,
                window_registry: &registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::PersistentHost,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &passive_input,
            },
        ),
        Err(PatchError::NonIntrusiveSafetyClassificationRefused)
    );

    // Backdated start beyond 300-second clock-skew allowance is refused.
    assert!(matches!(
        campaign.admit_endpoint_execution_in_ledger(
            &ledger,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: "ep-icu-01",
                idempotency_key: "idem-icu-backdate",
                endpoint_scopes: &full_scopes,
                lease_epoch: campaign.epoch(),
                lease_revision: campaign.revision(),
                lease_content_digest: campaign.content_digest(),
                endpoint_online: true,
                now_secs: now_secs + 1_800,
                start_utc_secs: now_secs + 1_100,
                max_duration_secs: 300,
                safe_stop_margin_secs: 100,
                window_registry: &registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::PersistentHost,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &intrusive_safe,
            },
        ),
        Err(PatchError::BackdatedAdmissionStart { .. })
    ));

    let admit_icu = |camp: &CampaignRevision,
                     l: &EndpointExecutionLedger,
                     ep: &str,
                     idem: &str|
     -> Result<EndpointAdmissionTicket, PatchError> {
        camp.admit_endpoint_execution_in_ledger(
            l,
            &EndpointAdmissionRequest {
                tenant_id: tenant_id.clone(),
                endpoint_id: ep,
                idempotency_key: idem,
                endpoint_scopes: &full_scopes,
                lease_epoch: camp.epoch(),
                lease_revision: camp.revision(),
                lease_content_digest: camp.content_digest(),
                endpoint_online: true,
                now_secs: now_secs + 1_100,
                start_utc_secs: now_secs + 1_100,
                max_duration_secs: 300,
                safe_stop_margin_secs: 100,
                window_registry: &registry,
                candidate_recovery_plan: &recovery,
                environment: &ExecutionEnvironment::PersistentHost,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &intrusive_safe,
            },
        )
    };
    let icu_now = now_secs + 1_100;

    // Concurrent endpoint execution, per-tenant quota isolation, and post-eviction durable completion.
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-01", "idem-a")?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-icu-01",
            "idem-a",
            campaign.epoch(),
            icu_now,
            EndpointExecutionState::Queued,
            Some(ticket),
        )?,
        DeliveryOutcome::AcceptedNew
    );
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-01", "idem-b")?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-icu-01",
            "idem-b",
            campaign.epoch(),
            icu_now,
            EndpointExecutionState::Queued,
            Some(ticket),
        ),
        Err(PatchError::ConcurrentEndpointExecution {
            endpoint_id: String::from("ep-icu-01"),
        })
    );
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-01", "idem-a")?;
    ledger.record_delivery(
        &campaign,
        "ep-icu-01",
        "idem-a",
        campaign.epoch(),
        icu_now,
        EndpointExecutionState::Dispatched,
        Some(ticket),
    )?;
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-01", "idem-a")?;
    ledger.record_delivery(
        &campaign,
        "ep-icu-01",
        "idem-a",
        campaign.epoch(),
        icu_now,
        EndpointExecutionState::Applying,
        Some(ticket),
    )?;
    ledger.record_delivery(
        &campaign,
        "ep-icu-01",
        "idem-a",
        campaign.epoch(),
        icu_now,
        EndpointExecutionState::VerifiedSucceeded,
        None,
    )?;
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-02", "idem-c")?;
    ledger.record_delivery(
        &campaign,
        "ep-icu-02",
        "idem-c",
        campaign.epoch(),
        icu_now,
        EndpointExecutionState::Queued,
        Some(ticket),
    )?;
    ledger.record_delivery(
        &campaign,
        "ep-icu-02",
        "idem-c",
        campaign.epoch(),
        icu_now,
        EndpointExecutionState::FailedTerminal,
        None,
    )?;
    assert_eq!(ledger.tenant_entry_count(&tenant_id), 2);
    let ticket = admit_icu(&campaign, &ledger, "ep-icu-02", "idem-d")?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-icu-02",
            "idem-d",
            campaign.epoch(),
            icu_now,
            EndpointExecutionState::Queued,
            Some(ticket),
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(ledger.compact_terminal_records_for_tenant(&tenant_id), 2);
    assert_eq!(ledger.tombstone_count(), 2);
    assert_eq!(ledger.tenant_entry_count(&tenant_id), 2);
    assert_eq!(ledger.tenant_entry_count(&other_tenant), 0);
    // Re-dispatching ep-icu-01 under a fresh key after terminal compaction is still blocked durably,
    // and replaying ep-icu-02's consumed FailedTerminal key as Queued is also rejected.
    let ticket = admit_icu(
        &campaign,
        &ledger,
        "ep-icu-01",
        "idem-replay-after-compaction",
    )?;
    assert_eq!(
        ledger.record_delivery(
            &campaign,
            "ep-icu-01",
            "idem-replay-after-compaction",
            campaign.epoch(),
            icu_now,
            EndpointExecutionState::Queued,
            Some(ticket),
        ),
        Err(PatchError::EndpointExecutionAlreadyCompleted {
            endpoint_id: String::from("ep-icu-01"),
        })
    );
    assert!(matches!(
        ledger.record_delivery(
            &campaign,
            "ep-icu-02",
            "idem-c",
            campaign.epoch(),
            icu_now,
            EndpointExecutionState::Queued,
            None,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // A stale Fail health signal still halts the active ring instead of silently downgrading to Hold.
    let stale_fail_signals = [HealthSignalObservation {
        signal_id: "icu-health",
        status: Some(HealthPredicateStatus::Fail),
        observed_at_secs: now_secs - 10_000,
    }];
    let halt_eval = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        now_secs,
        &stale_fail_signals,
        &BTreeMap::new(),
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    )?;
    assert!(matches!(halt_eval.decision, GateDecision::Halted { .. }));
    assert_eq!(campaign.state(), CampaignState::Halted);
    // Once halted with zero active non-terminal executions, retirement pruning reclaims tenant quota.
    assert_eq!(ledger.prune_retired_campaign(&campaign)?, 2);
    assert_eq!(ledger.tenant_entry_count(&tenant_id), 0);
    assert!(ledger.is_empty());

    Ok(())
}

/// Deterministic seeded SplitMix64 PRNG for zero-dependency property-based tests.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }

    const fn gen_range_i64(&mut self, low: i64, high_exclusive: i64) -> i64 {
        let span = high_exclusive.wrapping_sub(low).cast_unsigned();
        low.wrapping_add((self.next_u64() % span).cast_signed())
    }
}

struct PropertyRetiredArchive {
    entries: Mutex<BTreeMap<(TenantId, String), u64>>,
    fail_lookups: AtomicBool,
}

impl PropertyRetiredArchive {
    fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            fail_lookups: AtomicBool::new(false),
        }
    }

    fn set(&self, tenant_id: TenantId, campaign_id: &str, hwm: u64) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert((tenant_id, campaign_id.to_owned()), hwm);
        }
    }

    fn remove(&self, tenant_id: &TenantId, campaign_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(&(tenant_id.clone(), campaign_id.to_owned()));
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail_lookups.store(fail, Ordering::SeqCst);
    }
}

impl RetiredCampaignArchive for PropertyRetiredArchive {
    fn archived_high_water_mark(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        if self.fail_lookups.load(Ordering::SeqCst) {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "property archive outage",
            });
        }
        let guard = self
            .entries
            .lock()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "property archive lock poisoned",
            })?;
        Ok(guard
            .get(&(tenant_id.clone(), campaign_id.to_owned()))
            .copied())
    }
}

fn build_property_window_registry(
    tenant_id: &TenantId,
    endpoints: &[String],
) -> Result<MaintenanceWindowRegistry, PatchError> {
    let scope_set = BTreeSet::from([String::from("scope:prop")]);
    let endpoint_scope_memberships = endpoints
        .iter()
        .map(|ep| (ep.clone(), scope_set.clone()))
        .collect();
    Ok(MaintenanceWindowRegistry {
        tenant_id: tenant_id.clone(),
        window_revision_id: String::from("win-prop"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant_id.clone(),
                target_scope: String::from("scope:prop"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x5a; 32]),
            interval: WindowInterval::new(1_000, 10_000)?,
        }],
        endpoint_scope_memberships,
        pinned_timezone_digests: BTreeMap::new(),
    })
}

fn admit_property_endpoint(
    camp: &CampaignRevision,
    ledger: &EndpointExecutionLedger,
    endpoint_id: &str,
    idempotency_key: &str,
) -> Result<EndpointAdmissionTicket, PatchError> {
    let endpoints: Vec<String> = camp
        .active_wave()
        .map(|w| w.pinned_cohort().iter().cloned().collect())
        .unwrap_or_default();
    let registry = build_property_window_registry(camp.tenant_id(), &endpoints)?;
    let scopes = BTreeSet::from([String::from("scope:prop")]);
    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: false,
        min_battery_percent: 0,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: Some(100),
    };
    let safety_input = SafetyEvaluationInput {
        criticality: DeviceCriticality::Standard,
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        vendor_action_supported: true,
        override_present: false,
        override_valid_and_in_scope: false,
        active_use: SafetyValue::Safe,
        patient_in_care: SafetyValue::Safe,
        service_health: SafetyValue::Safe,
        redundancy: SafetyValue::Safe,
        redundancy_reservation_leaves_healthy_member: true,
        additional_sources_verified: true,
        execution_gates_satisfied: true,
    };
    camp.admit_endpoint_execution_in_ledger(
        ledger,
        &EndpointAdmissionRequest {
            tenant_id: camp.tenant_id().clone(),
            endpoint_id,
            idempotency_key,
            endpoint_scopes: &scopes,
            lease_epoch: camp.epoch(),
            lease_revision: camp.revision(),
            lease_content_digest: camp.content_digest(),
            endpoint_online: true,
            now_secs: 1_000,
            start_utc_secs: 1_000,
            max_duration_secs: 60,
            safe_stop_margin_secs: 30,
            window_registry: &registry,
            candidate_recovery_plan: camp.recovery_plan(),
            environment: &ExecutionEnvironment::PersistentHost,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safety_input,
        },
    )
}

fn build_property_campaign(
    tenant_id: &TenantId,
    campaign_id: &str,
    revision: u64,
    endpoints: &[String],
    content_seed: u8,
) -> Result<CampaignRevision, PatchError> {
    let cohort: BTreeSet<String> = endpoints.iter().cloned().collect();
    let cohort_digest = compute_cohort_digest(&cohort)?;
    let window_registry = build_property_window_registry(tenant_id, endpoints)?;
    let window_registry_digest = compute_window_registry_digest(&window_registry)?;
    let gate_policy = GatePolicy {
        min_success_rate: RationalThreshold::new(80, 100)?,
        max_failure_rate: Some(RationalThreshold::new(20, 100)?),
        minimum_sample: 1,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 300,
        default_signal_max_age_secs: 300,
        required_signals: vec![RequiredHealthSignal::new("prop-health", 300)],
    };
    let recovery = RecoveryPlan {
        class: RecoveryClass::Irreversible,
        mechanism: MechanismGuarantee::None,
        support_profile_id: String::from("linux-generic-x86_64"),
        reversal_fixture: None,
        max_fixture_age_secs: None,
        uninstall_window_expires_at_secs: None,
        operator_instructions: String::from(
            "Irreversible procedure documented for deterministic property test.",
        ),
    };
    let camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: campaign_id.to_owned(),
        revision,
        tenant_id: tenant_id.clone(),
        catalog_snapshot_id: format!("snap-{campaign_id}-{revision}"),
        artifact_ids: BTreeSet::from([String::from("pkg-core")]),
        content_digest: Sha256Digest::from_bytes([content_seed; 32]),
        recovery_plan: recovery,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy,
                default_window_revision_id: String::from("win-prop"),
                default_window_registry_digest: window_registry_digest,
            },
            wave_cohorts: vec![(cohort, cohort_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    Ok(camp)
}

#[test]
fn property_ledger_quota_and_reservation_invariants() -> Result<(), PatchError> {
    let mut rng = SplitMix64::new(0x51a7_c0de_2026_0001);
    let global_cap = 24usize;
    let min_tenants = 3usize;
    let per_tenant_cap = global_cap / min_tenants; // 8
    let tenants = [
        TenantId::from_bytes([0x11; 16]),
        TenantId::from_bytes([0x22; 16]),
        TenantId::from_bytes([0x33; 16]),
    ];

    let mut successful_halts = 0usize;
    let mut successful_prunes = 0usize;
    let mut halt_nonce_seq = 0u64;

    for trial in 0..20usize {
        let mut ledger = EndpointExecutionLedger::with_fair_share(global_cap, min_tenants)?;
        let mut campaigns: Vec<CampaignRevision> = Vec::new();
        let mut next_rev: BTreeMap<(usize, usize), u64> = BTreeMap::new();
        let mut delivered_keys: Vec<(usize, String, String, EndpointExecutionState)> = Vec::new();

        for iter_idx in 0..80usize {
            let op = rng.gen_range_usize(10);
            match op {
                // Admit a new campaign for a random tenant with 1..=3 endpoints.
                0..=2 => {
                    let t_idx = rng.gen_range_usize(tenants.len());
                    let c_slot = rng.gen_range_usize(4);
                    let rev = next_rev.entry((t_idx, c_slot)).or_insert(0);
                    *rev += 1;
                    let ep_count = 1 + rng.gen_range_usize(3);
                    let eps: Vec<String> = (0..ep_count)
                        .map(|i| format!("ep-{trial}-{iter_idx}-{i}"))
                        .collect();
                    let mut camp = build_property_campaign(
                        &tenants[t_idx],
                        &format!("camp-t{t_idx}-s{c_slot}"),
                        *rev,
                        &eps,
                        u8::try_from((trial + iter_idx) & 0xff).unwrap_or(1),
                    )?;
                    let max_attempts = 1 + rng.gen_range_usize(2);
                    let expected_reserved = ep_count * max_attempts;
                    let before_global = ledger.remaining_global_capacity();
                    let before_tenant = ledger.remaining_tenant_capacity(&tenants[t_idx]);
                    match ledger.admit_campaign(&camp, max_attempts) {
                        Ok(reserved) => {
                            assert_eq!(reserved, expected_reserved);
                            assert!(expected_reserved <= before_global);
                            assert!(expected_reserved <= before_tenant);
                            camp.activate_in_ledger(&mut ledger)?;
                            campaigns.push(camp);
                        }
                        Err(
                            PatchError::ExecutionLedgerCapacityExceeded { .. }
                            | PatchError::TenantExecutionLedgerQuotaExceeded { .. }
                            | PatchError::CampaignRevisionRetired { .. },
                        ) => {
                            // Failed admission must not leak reservations.
                            assert_eq!(ledger.remaining_global_capacity(), before_global);
                            assert_eq!(
                                ledger.remaining_tenant_capacity(&tenants[t_idx]),
                                before_tenant
                            );
                        }
                        Err(other) => return Err(other),
                    }
                }
                // Record a new delivery or advance an existing non-terminal delivery.
                3..=6 => {
                    if !campaigns.is_empty() {
                        let c_idx = rng.gen_range_usize(campaigns.len());
                        let camp = &campaigns[c_idx];
                        if camp.state() == CampaignState::Active {
                            let ep_list: Vec<String> = camp
                                .active_wave()
                                .map(|w| w.pinned_cohort().iter().cloned().collect())
                                .unwrap_or_default();
                            if !ep_list.is_empty() {
                                let ep = ep_list[rng.gen_range_usize(ep_list.len())].clone();
                                let existing = delivered_keys.iter().position(|(idx, e, _, st)| {
                                    *idx == c_idx && e == &ep && !st.is_terminal()
                                });
                                if let Some(pos) = existing {
                                    let (_, ref e_id, ref idem, cur_state) = delivered_keys[pos];
                                    let next_state = match cur_state {
                                        EndpointExecutionState::Queued => {
                                            EndpointExecutionState::Dispatched
                                        }
                                        EndpointExecutionState::Dispatched => {
                                            EndpointExecutionState::Applying
                                        }
                                        EndpointExecutionState::Applying => {
                                            if rng.gen_range_usize(3) == 0 {
                                                EndpointExecutionState::FailedTerminal
                                            } else {
                                                EndpointExecutionState::VerifiedSucceeded
                                            }
                                        }
                                        _ => EndpointExecutionState::VerifiedSucceeded,
                                    };
                                    let ticket = if next_state.is_forward_dispatch_state() {
                                        admit_property_endpoint(camp, &ledger, e_id, idem).ok()
                                    } else {
                                        None
                                    };
                                    let res = ledger.record_delivery(
                                        camp,
                                        e_id,
                                        idem,
                                        camp.epoch(),
                                        1_000,
                                        next_state,
                                        ticket,
                                    );
                                    if res.is_ok() {
                                        delivered_keys[pos].3 = next_state;
                                    }
                                } else {
                                    let idem = format!("idem-{iter_idx}");
                                    let target_final = rng.gen_range_usize(4);
                                    let q_ticket =
                                        admit_property_endpoint(camp, &ledger, &ep, &idem).ok();
                                    if ledger
                                        .record_delivery(
                                            camp,
                                            &ep,
                                            &idem,
                                            camp.epoch(),
                                            1_000,
                                            EndpointExecutionState::Queued,
                                            q_ticket,
                                        )
                                        .is_ok()
                                    {
                                        let mut cur = EndpointExecutionState::Queued;
                                        let d_ticket = if target_final >= 1 {
                                            admit_property_endpoint(camp, &ledger, &ep, &idem).ok()
                                        } else {
                                            None
                                        };
                                        if target_final >= 1
                                            && ledger
                                                .record_delivery(
                                                    camp,
                                                    &ep,
                                                    &idem,
                                                    camp.epoch(),
                                                    1_000,
                                                    EndpointExecutionState::Dispatched,
                                                    d_ticket,
                                                )
                                                .is_ok()
                                        {
                                            cur = EndpointExecutionState::Dispatched;
                                            let a_ticket = if target_final >= 2 {
                                                admit_property_endpoint(camp, &ledger, &ep, &idem)
                                                    .ok()
                                            } else {
                                                None
                                            };
                                            if target_final >= 2
                                                && ledger
                                                    .record_delivery(
                                                        camp,
                                                        &ep,
                                                        &idem,
                                                        camp.epoch(),
                                                        1_000,
                                                        EndpointExecutionState::Applying,
                                                        a_ticket,
                                                    )
                                                    .is_ok()
                                            {
                                                cur = EndpointExecutionState::Applying;
                                                if target_final == 3
                                                    && ledger
                                                        .record_delivery(
                                                            camp,
                                                            &ep,
                                                            &idem,
                                                            camp.epoch(),
                                                            1_000,
                                                            EndpointExecutionState::VerifiedSucceeded,
                                                            None,
                                                        )
                                                        .is_ok()
                                                {
                                                    cur = EndpointExecutionState::VerifiedSucceeded;
                                                }
                                            }
                                        }
                                        delivered_keys.push((c_idx, ep, idem, cur));
                                    }
                                }
                            }
                        }
                    }
                }
                // Compact terminal records for a random tenant.
                7 => {
                    let t_idx = rng.gen_range_usize(tenants.len());
                    let _ = ledger.compact_terminal_records_for_tenant(&tenants[t_idx]);
                }
                // Halt and prune a random campaign when possible, draining selected outstanding
                // deliveries to a terminal state so retirement pruning and reservation release
                // are actively exercised across trials.
                _ => {
                    if !campaigns.is_empty() {
                        let c_idx = rng.gen_range_usize(campaigns.len());
                        if campaigns[c_idx].state() == CampaignState::Active {
                            halt_nonce_seq += 1;
                            let nonce = format!(
                                "prop-retire-{trial:04}-{iter_idx:04}-{halt_nonce_seq:08x}-a9f3e7c1"
                            );
                            match campaigns[c_idx].halt_in_ledger(&mut ledger, 2_000, nonce) {
                                Ok(_) => {
                                    successful_halts += 1;
                                }
                                Err(PatchError::CampaignRevisionRetired { .. }) => {}
                                Err(other) => return Err(other),
                            }
                        }
                        if campaigns[c_idx].state() == CampaignState::Halted {
                            if rng.gen_range_usize(2) == 0 {
                                let camp = &campaigns[c_idx];
                                for (k_idx, ep_id, idem, cur_state) in &mut delivered_keys {
                                    if *k_idx == c_idx
                                        && !cur_state.is_terminal()
                                        && ledger
                                            .record_delivery(
                                                camp,
                                                ep_id,
                                                idem,
                                                camp.epoch(),
                                                1_000,
                                                EndpointExecutionState::FailedTerminal,
                                                None,
                                            )
                                            .is_ok()
                                    {
                                        *cur_state = EndpointExecutionState::FailedTerminal;
                                    }
                                }
                            }
                            match ledger.prune_retired_campaign(&campaigns[c_idx]) {
                                Ok(_) => {
                                    successful_prunes += 1;
                                }
                                Err(
                                    PatchError::InvalidCampaignState { .. }
                                    | PatchError::CampaignRevisionRetired { .. },
                                ) => {}
                                Err(other) => return Err(other),
                            }
                        }
                    }
                }
            }

            // Core quota & accounting invariants MUST hold after every single operation.
            // Note: `ledger.len()` already includes both active/full records and tombstones.
            let total_entries = ledger.len();
            assert!(ledger.tombstone_count() <= total_entries);
            assert!(total_entries <= global_cap);
            assert!(ledger.remaining_global_capacity() <= global_cap);
            assert!(total_entries + ledger.remaining_global_capacity() <= global_cap);
            let mut sum_tenants = 0usize;
            for t in &tenants {
                let t_count = ledger.tenant_entry_count(t);
                assert!(t_count <= per_tenant_cap);
                assert!(ledger.remaining_tenant_capacity(t) <= per_tenant_cap);
                assert!(t_count + ledger.remaining_tenant_capacity(t) <= per_tenant_cap);
                sum_tenants += t_count;
            }
            assert_eq!(sum_tenants, total_entries);
        }
    }
    assert!(successful_halts > 0);
    assert!(successful_prunes > 0);
    Ok(())
}

#[test]
fn property_retired_watermark_monotonicity_across_archive_lifecycle() -> Result<(), PatchError> {
    let mut rng = SplitMix64::new(0x51a7_c0de_2026_0002);
    let tenants = [
        TenantId::from_bytes([0x41; 16]),
        TenantId::from_bytes([0x42; 16]),
    ];
    let camp_names = ["camp-alpha", "camp-beta", "camp-gamma", "camp-delta"];

    for _trial in 0..16usize {
        let mut active_archive = Arc::new(PropertyRetiredArchive::new());
        let mut ledger = EndpointExecutionLedger::new()
            .with_retired_campaign_limits(16, 8)?
            .with_reclaimed_watermark_limit(16)?
            .with_retired_campaign_archive(
                Arc::clone(&active_archive) as Arc<dyn RetiredCampaignArchive>
            )?;

        // Ground-truth monotonic watermark floor per (tenant, campaign).
        let mut expected_floor: BTreeMap<(TenantId, String), u64> = BTreeMap::new();
        let mut reclaimed_floor: BTreeMap<(TenantId, String), u64> = BTreeMap::new();

        for _iter_idx in 0..60usize {
            let t = tenants[rng.gen_range_usize(tenants.len())].clone();
            let c = camp_names[rng.gen_range_usize(camp_names.len())];
            let key = (t.clone(), c.to_owned());

            match rng.gen_range_usize(6) {
                // Record a retired revision HWM in memory (possibly lower or higher than current).
                0 | 1 => {
                    let rev = 1 + u64::try_from(rng.gen_range_usize(20)).unwrap_or(0);
                    ledger.record_retired_revision_high_water_mark(t.clone(), c, rev)?;
                    expected_floor
                        .entry(key)
                        .and_modify(|cur| *cur = (*cur).max(rev))
                        .or_insert(rev);
                }
                // Sync exported markers to archive and reclaim.
                2 => {
                    let exported = ledger.export_retired_markers()?;
                    let mut keys_to_reclaim = Vec::new();
                    for marker in exported.retired_markers {
                        let k = (marker.tenant_id.clone(), marker.campaign_id.clone());
                        let target = marker
                            .retired_high_water_mark
                            .max(reclaimed_floor.get(&k).copied().unwrap_or(0))
                            .max(expected_floor.get(&k).copied().unwrap_or(0))
                            + u64::try_from(rng.gen_range_usize(3)).unwrap_or(0);
                        active_archive.set(marker.tenant_id.clone(), &marker.campaign_id, target);
                        expected_floor
                            .entry(k.clone())
                            .and_modify(|cur| *cur = (*cur).max(target))
                            .or_insert(target);
                        keys_to_reclaim.push((k, target));
                    }
                    let reclaim_slice: Vec<(TenantId, String)> =
                        keys_to_reclaim.iter().map(|(k, _)| k.clone()).collect();
                    let removed = ledger.reclaim_archived_retired_markers(&reclaim_slice)?;
                    assert_eq!(removed, reclaim_slice.len());
                    for (k, target) in keys_to_reclaim {
                        reclaimed_floor
                            .entry(k)
                            .and_modify(|cur| *cur = (*cur).max(target))
                            .or_insert(target);
                    }
                }
                // Inject archive regression or deletion on a reclaimed key -> MUST fail closed,
                // then restore archive and confirm continuity.
                3 => {
                    if let Some((rk, &floor)) = reclaimed_floor.iter().next() {
                        if floor > 1 && rng.gen_range_usize(2) == 0 {
                            active_archive.set(rk.0.clone(), &rk.1, floor - 1);
                        } else {
                            active_archive.remove(&rk.0, &rk.1);
                        }
                        assert!(
                            ledger
                                .effective_retired_revision_high_water_mark(&rk.0, &rk.1)
                                .is_err()
                        );
                        // Restore archive to >= floor.
                        let restored = expected_floor.get(rk).copied().unwrap_or(floor).max(floor);
                        active_archive.set(rk.0.clone(), &rk.1, restored);
                    }
                }
                // Attempt archive swap: either invalid (missing/regressed/outage -> fail closed
                // without swapping) or valid (satisfies all reclaimed floors -> swaps cleanly).
                4 => {
                    let candidate = Arc::new(PropertyRetiredArchive::new());
                    let make_valid = rng.gen_range_usize(2) == 0 || reclaimed_floor.is_empty();
                    if make_valid {
                        for (k, &floor) in &reclaimed_floor {
                            let target = expected_floor.get(k).copied().unwrap_or(floor).max(floor)
                                + u64::try_from(rng.gen_range_usize(2)).unwrap_or(0);
                            candidate.set(k.0.clone(), &k.1, target);
                            expected_floor
                                .entry(k.clone())
                                .and_modify(|cur| *cur = (*cur).max(target))
                                .or_insert(target);
                        }
                        ledger.set_retired_campaign_archive(
                            Arc::clone(&candidate) as Arc<dyn RetiredCampaignArchive>
                        )?;
                        for (k, floor) in &mut reclaimed_floor {
                            if let Some(&ef) = expected_floor.get(k) {
                                *floor = (*floor).max(ef);
                            }
                        }
                        active_archive = candidate;
                    } else {
                        // Omit all keys or inject outage.
                        if rng.gen_range_usize(2) == 0 {
                            candidate.set_fail(true);
                        }
                        assert!(
                            ledger
                                .set_retired_campaign_archive(
                                    Arc::clone(&candidate) as Arc<dyn RetiredCampaignArchive>,
                                )
                                .is_err()
                        );
                    }
                }
                // Verify archive outage fails closed on effective HWM lookup.
                _ => {
                    active_archive.set_fail(true);
                    assert!(
                        ledger
                            .effective_retired_revision_high_water_mark(&t, c)
                            .is_err()
                    );
                    active_archive.set_fail(false);
                }
            }

            // Monotonicity invariant: every tracked key's effective HWM >= expected_floor.
            for (k, &floor) in &expected_floor {
                let observed = ledger.effective_retired_revision_high_water_mark(&k.0, &k.1)?;
                assert!(
                    observed >= Some(floor),
                    "effective HWM regressed: observed={observed:?}, floor={floor}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn property_cohort_accounting_conserves_pinned_cohort_size() -> Result<(), PatchError> {
    let mut rng = SplitMix64::new(0x51a7_c0de_2026_0003);
    let tenant_id = TenantId::from_bytes([0x55; 16]);

    for trial in 0..40usize {
        let cohort_size = 1 + rng.gen_range_usize(15);
        let endpoints: Vec<String> = (0..cohort_size).map(|i| format!("ep-{i:02}")).collect();
        let mut camp = build_property_campaign(
            &tenant_id,
            &format!("camp-cohort-{trial}"),
            1,
            &endpoints,
            u8::try_from(trial & 0xff).unwrap_or(1),
        )?;
        let mut ledger = EndpointExecutionLedger::with_fair_share(128, 1)?;
        camp.activate_in_ledger(&mut ledger)?;
        let mut dispositions = BTreeMap::new();

        for (idx, ep) in endpoints.iter().enumerate() {
            let key = format!("k-{idx}");
            match rng.gen_range_usize(9) {
                0 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Applying,
                        Some(t),
                    )?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::VerifiedSucceeded,
                        None,
                    )?;
                }
                1 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::FailedTerminal,
                        None,
                    )?;
                }
                2 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::FailedTerminal,
                        None,
                    )?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::RecoveredAfterFailure,
                        None,
                    )?;
                }
                3 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                }
                4 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                }
                5 => {
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Queued,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(&camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Applying,
                        Some(t),
                    )?;
                    ledger.record_delivery(
                        &camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::RebootPending,
                        None,
                    )?;
                }
                6 => {
                    dispositions.insert(ep.clone(), UnstartedEndpointStatus::Offline);
                }
                7 => {
                    dispositions.insert(ep.clone(), UnstartedEndpointStatus::Skipped);
                }
                _ => {
                    // Unstarted with no explicit disposition -> counted fail-closed.
                }
            }
        }

        let counts = ledger.derive_active_wave_cohort_counts(&camp, &dispositions)?;
        let summary = cohort_denominator(&counts);
        assert_eq!(
            usize::try_from(summary.denominator).unwrap_or(usize::MAX),
            cohort_size
        );
        let explicit_sum = u64::from(counts.verified_succeeded)
            + u64::from(counts.failed_terminal)
            + u64::from(counts.recovered_after_failure)
            + u64::from(counts.offline)
            + u64::from(counts.skipped)
            + u64::from(counts.pending)
            + u64::from(counts.reboot_pending)
            + u64::from(counts.unknown);
        assert_eq!(explicit_sum, summary.denominator);
    }
    Ok(())
}

#[test]
fn property_maintenance_window_algebra_commutativity_idempotence_and_canonical_form()
-> Result<(), WindowError> {
    let mut rng = SplitMix64::new(0x51a7_c0de_2026_0004);
    let tenant_id = TenantId::from_bytes([0x66; 16]);
    let scopes = ["site:a", "group:b", "device:c"];
    let policies = [
        Sha256Digest::from_bytes([0x10; 32]),
        Sha256Digest::from_bytes([0x20; 32]),
    ];

    for _trial in 0..80usize {
        let count = rng.gen_range_usize(12);
        let mut windows = Vec::with_capacity(count);
        for _ in 0..count {
            let scope = scopes[rng.gen_range_usize(scopes.len())];
            let policy = policies[rng.gen_range_usize(policies.len())];
            let a = rng.gen_range_i64(-20, 40);
            let len = rng.gen_range_i64(1, 15);
            windows.push(ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: tenant_id.clone(),
                    target_scope: scope.to_owned(),
                },
                gate_policy_digest: policy,
                interval: WindowInterval::new(a, a + len)?,
            });
        }

        let canonical = evaluate_overlapping_windows(&windows)?;

        // 1. Canonical output invariant: strictly sorted, non-empty, non-adjacent intervals.
        for pair in canonical.windows(2) {
            assert!(pair[0].start_utc < pair[0].end_utc);
            assert!(pair[0].end_utc < pair[1].start_utc);
        }
        if let Some(last) = canonical.last() {
            assert!(last.start_utc < last.end_utc);
        }

        // 2. Permutation invariance (commutativity / associativity).
        let mut reversed = windows.clone();
        reversed.reverse();
        assert_eq!(evaluate_overlapping_windows(&reversed)?, canonical);

        // 3. Idempotence: duplicating every window leaves effective intervals unchanged.
        let mut doubled = windows.clone();
        doubled.extend(windows.iter().cloned());
        assert_eq!(evaluate_overlapping_windows(&doubled)?, canonical);

        // 4. Independent point-wise membership oracle across the full coordinate domain [-25, 60].
        let mut groups: BTreeMap<(String, Sha256Digest), Vec<WindowInterval>> = BTreeMap::new();
        for w in &windows {
            groups
                .entry((w.scope.target_scope.clone(), w.gate_policy_digest))
                .or_default()
                .push(w.interval);
        }
        for t in -25..=60i64 {
            let in_canonical = canonical
                .iter()
                .any(|iv| iv.start_utc <= t && t < iv.end_utc);
            let in_oracle = !groups.is_empty()
                && groups
                    .values()
                    .all(|ivs| ivs.iter().any(|iv| iv.start_utc <= t && t < iv.end_utc));
            assert_eq!(in_canonical, in_oracle, "mismatch at t={t}");
        }
    }
    Ok(())
}

#[test]
fn archive_observation_advances_continuity_floor_and_enforces_quotas_export_restore_and_swap()
-> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0x91; 16]);
    let t2 = TenantId::from_bytes([0x92; 16]);

    // Case 1: Existing reclaimed floor = 1, no in-memory marker; archive advances to 10,
    // lookup retains 10, subsequent regression to 7 (> 1, < 10) fails closed on both lookup
    // and campaign admission/delivery, and floor 10 survives export/restore and archive swap.
    let archive = Arc::new(PropertyRetiredArchive::new());
    archive.set(t1.clone(), "camp-cont", 1);

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(8, 4)?
        .with_reclaimed_watermark_limits(8, 4)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;

    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-cont", 1)?;
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-cont"))])?,
        1
    );
    assert_eq!(
        ledger.retired_revision_high_water_mark(&t1, "camp-cont"),
        None
    );

    // Archive advances to 10 externally; ordinary lookup observes and retains floor 10.
    archive.set(t1.clone(), "camp-cont", 10);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-cont")?,
        Some(10)
    );
    let exported = ledger.export_retired_markers()?;
    assert_eq!(exported.reclaimed_watermarks.len(), 1);
    assert_eq!(exported.reclaimed_watermarks[0].retired_high_water_mark, 10);

    // Archive regresses to 7 (above original floor 1, below observed 10) -> fail closed!
    archive.set(t1.clone(), "camp-cont", 7);
    assert!(matches!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-cont"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    let rev8 = build_property_campaign(&t1, "camp-cont", 8, &["ep-1".to_owned()], 0x11)?;
    assert!(matches!(
        ledger.validate_campaign_capacity(&rev8, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert!(matches!(
        ledger.record_delivery(
            &rev8,
            "ep-1",
            "idk-rev8",
            rev8.epoch(),
            1_000,
            EndpointExecutionState::Queued,
            None,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Archive replacement below 10 fails closed; replacement at 10 succeeds.
    let stale_replacement = Arc::new(PropertyRetiredArchive::new());
    stale_replacement.set(t1.clone(), "camp-cont", 9);
    assert!(matches!(
        ledger.set_retired_campaign_archive(
            Arc::clone(&stale_replacement) as Arc<dyn RetiredCampaignArchive>,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    let current_replacement = Arc::new(PropertyRetiredArchive::new());
    current_replacement.set(t1.clone(), "camp-cont", 10);
    ledger.set_retired_campaign_archive(
        Arc::clone(&current_replacement) as Arc<dyn RetiredCampaignArchive>
    )?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-cont")?,
        Some(10)
    );
    // Revision 8..=10 remain blocked by retirement check.
    assert!(matches!(
        ledger.validate_campaign_capacity(&rev8, 1),
        Err(PatchError::CampaignRevisionRetired {
            presented_revision: 8,
            retired_high_water_mark: 10,
            ..
        })
    ));

    // Restore exported snapshot into a restarted ledger: archive at 9 fails closed, 10 succeeds.
    let mut restarted_bad = EndpointExecutionLedger::new().with_retired_campaign_archive(
        Arc::clone(&stale_replacement) as Arc<dyn RetiredCampaignArchive>,
    )?;
    assert!(matches!(
        restarted_bad.restore_retired_markers(&exported),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    let mut restarted_ok =
        EndpointExecutionLedger::new()
            .with_retired_campaign_archive(
                Arc::clone(&current_replacement) as Arc<dyn RetiredCampaignArchive>
            )?;
    restarted_ok.restore_retired_markers(&exported)?;
    assert_eq!(
        restarted_ok.effective_retired_revision_high_water_mark(&t1, "camp-cont")?,
        Some(10)
    );

    // If an active execution exists at rev 11 while the snapshot asks for floor 10 and the
    // archive has already advanced to 12, restore_retired_markers rejects the conflict.
    let mut active_rev11 =
        build_property_campaign(&t1, "camp-cont", 11, &["ep-1".to_owned()], 0x22)?;
    let mut conflict_ledger =
        EndpointExecutionLedger::new()
            .with_retired_campaign_archive(
                Arc::clone(&current_replacement) as Arc<dyn RetiredCampaignArchive>
            )?;
    active_rev11.activate_in_ledger(&mut conflict_ledger)?;
    let ticket_rev11 =
        admit_property_endpoint(&active_rev11, &conflict_ledger, "ep-1", "idk-rev11")?;
    conflict_ledger.record_delivery(
        &active_rev11,
        "ep-1",
        "idk-rev11",
        active_rev11.epoch(),
        1_000,
        EndpointExecutionState::Queued,
        Some(ticket_rev11),
    )?;
    current_replacement.set(t1.clone(), "camp-cont", 12);
    assert!(matches!(
        conflict_ledger.restore_retired_markers(&exported),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    // And restoring an older snapshot (floor 10) over an existing higher floor (10) when archive
    // regressed to 9 fails closed via required_floor = floor.max(existing_floor).
    let lower_snapshot = munio_patch::campaign::RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: vec![munio_patch::campaign::RetiredCampaignMarker {
            tenant_id: t1.clone(),
            campaign_id: String::from("camp-cont"),
            retired_high_water_mark: 5,
        }],
        durable_floor_anchor_checkpoints: BTreeMap::new(),
    };
    current_replacement.set(t1.clone(), "camp-cont", 9);
    assert!(matches!(
        restarted_ok.restore_retired_markers(&lower_snapshot),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Case 2: Newly observed keys from an archive enforce per-tenant and global floor quotas,
    // reject invalid zero watermarks, and reject invalid campaign IDs.
    let quota_archive = Arc::new(PropertyRetiredArchive::new());
    quota_archive.set(t1.clone(), "k-1", 3);
    quota_archive.set(t1.clone(), "k-2", 4);
    quota_archive.set(t2.clone(), "k-3", 5);
    quota_archive.set(t2.clone(), "k-zero", 0);
    quota_archive.set(t2.clone(), " bad id ", 2);

    let mut bounded = EndpointExecutionLedger::new()
        .with_reclaimed_watermark_limits(2, 1)?
        .with_retired_campaign_archive(
            Arc::clone(&quota_archive) as Arc<dyn RetiredCampaignArchive>
        )?;
    assert!(matches!(
        bounded.effective_retired_revision_high_water_mark(&t2, "k-zero"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert!(matches!(
        bounded.effective_retired_revision_high_water_mark(&t2, " bad id "),
        Err(PatchError::InvalidField {
            field: "campaign_id"
        })
    ));
    assert_eq!(
        bounded.effective_retired_revision_high_water_mark(&t1, "k-1")?,
        Some(3)
    );
    // Re-observing an already tracked key advances its floor without consuming extra quota.
    quota_archive.set(t1.clone(), "k-1", 6);
    assert_eq!(
        bounded.effective_retired_revision_high_water_mark(&t1, "k-1")?,
        Some(6)
    );
    // Second distinct key for t1 exceeds per-tenant cap (1).
    assert!(matches!(
        bounded.effective_retired_revision_high_water_mark(&t1, "k-2"),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1
        })
    ));
    // Distinct tenant t2 fills the 2nd global slot cleanly.
    assert_eq!(
        bounded.effective_retired_revision_high_water_mark(&t2, "k-3")?,
        Some(5)
    );
    // Third tenant exceeds global cap (2).
    let t3 = TenantId::from_bytes([0x93; 16]);
    quota_archive.set(t3.clone(), "k-4", 9);
    assert!(matches!(
        bounded.effective_retired_revision_high_water_mark(&t3, "k-4"),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    ));
    Ok(())
}

#[test]
fn pause_receipt_endpoint_id_bounds_and_challenge_nonce_format_pinning() -> Result<(), PatchError> {
    let tenant = TenantId::from_bytes([0xa1; 16]);
    let signer = PrincipalId::parse("agent:pause-signer")
        .map_err(|_| PatchError::InvalidField { field: "signer_id" })?;
    let keys = signer_keys("pause-bound", 0x77);
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let authorized = [AuthorizedSigner {
        tenant_id: &tenant,
        principal_id: &signer,
        purpose: SignerPurpose::PauseReceipt,
        trusted_keys: &keys,
    }];

    // Pin structural challenge nonce format bounds (32..=128 printable ASCII, >= 8 distinct).
    assert!(munio_patch::campaign::validate_challenge_nonce(&"abcdefgh".repeat(4)).is_ok());
    assert!(munio_patch::campaign::validate_challenge_nonce(&"0123456789abcdef".repeat(8)).is_ok());
    assert!(matches!(
        munio_patch::campaign::validate_challenge_nonce(&"0123456789abcdef".repeat(2)[..31]),
        Err(PatchError::WeakChallengeNonce)
    ));
    assert!(matches!(
        munio_patch::campaign::validate_challenge_nonce(&format!(
            "{}x",
            "0123456789abcdef".repeat(8)
        )),
        Err(PatchError::WeakChallengeNonce)
    ));
    assert!(matches!(
        munio_patch::campaign::validate_challenge_nonce(&"abcdefg".repeat(5)),
        Err(PatchError::WeakChallengeNonce)
    ));
    assert!(matches!(
        munio_patch::campaign::validate_challenge_nonce("abcdefgh ijklmnop qrstuvwx 01234567"),
        Err(PatchError::WeakChallengeNonce)
    ));

    let valid_nonce = String::from("0123456789abcdef0123456789abcdef");

    // 256-byte endpoint_id succeeds.
    let ep_256 = "e".repeat(munio_patch::campaign::MAX_EXECUTION_ENDPOINT_ID_BYTES);
    let receipt_256 = PauseReceipt {
        tenant_id: tenant.clone(),
        campaign_id: String::from("camp-bound"),
        campaign_revision: 1,
        content_digest: Sha256Digest::from_bytes([0x42; 32]),
        endpoint_id: ep_256,
        campaign_epoch: 2,
        nonce: valid_nonce.clone(),
        issued_at_secs: 1_700_000_000,
        signer_id: signer.clone(),
    };
    let payload_256 = encode_pause_receipt_payload(&receipt_256)?;
    let env_256 = sign_envelope(SignatureDomain::PatchPauseReceipt, payload_256, &keys)?;
    let verified_256 = VerifiedPauseReceipt::verify(receipt_256, &env_256, &authorized, &crypto)?;
    assert_eq!(
        verified_256.receipt().endpoint_id.len(),
        munio_patch::campaign::MAX_EXECUTION_ENDPOINT_ID_BYTES
    );

    // 257-byte endpoint_id fails closed structurally even with a valid signature.
    let ep_256_str = "e".repeat(munio_patch::campaign::MAX_EXECUTION_ENDPOINT_ID_BYTES);
    let ep_257 = "e".repeat(munio_patch::campaign::MAX_EXECUTION_ENDPOINT_ID_BYTES + 1);
    let receipt_257 = PauseReceipt {
        tenant_id: tenant.clone(),
        campaign_id: String::from("camp-bound"),
        campaign_revision: 1,
        content_digest: Sha256Digest::from_bytes([0x42; 32]),
        endpoint_id: ep_257.clone(),
        campaign_epoch: 2,
        nonce: valid_nonce,
        issued_at_secs: 1_700_000_000,
        signer_id: signer.clone(),
    };
    let payload_257 = encode_pause_receipt_payload(&receipt_257)?;
    let env_257 = sign_envelope(SignatureDomain::PatchPauseReceipt, payload_257, &keys)?;
    assert!(matches!(
        VerifiedPauseReceipt::verify(receipt_257, &env_257, &authorized, &crypto),
        Err(PatchError::InvalidField {
            field: "pause_receipt"
        })
    ));

    // MaintenanceWindowRegistry endpoint_scope_memberships enforces the exact 256-byte cap.
    let scope_set = BTreeSet::from([String::from("scope:default")]);
    let mut reg_256 = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-1"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::from([(ep_256_str.clone(), scope_set.clone())]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_256)?;
    reg_256
        .endpoint_scope_memberships
        .insert(ep_257.clone(), scope_set.clone());
    assert!(matches!(
        compute_window_registry_digest(&reg_256),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships"
        })
    ));

    // CampaignRevision::admit_endpoint_execution_in_ledger enforces the exact 256-byte cap before state checks.
    let mut bound_ledger = EndpointExecutionLedger::new();
    let mut camp = build_property_campaign(
        &tenant,
        "camp-bound",
        1,
        std::slice::from_ref(&ep_256_str),
        0x42,
    )?;
    camp.activate_in_ledger(&mut bound_ledger)?;
    let env = ExecutionEnvironment::PersistentHost;
    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: false,
        min_battery_percent: 0,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: Some(100),
    };
    let safety_input = SafetyEvaluationInput {
        criticality: DeviceCriticality::Standard,
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        vendor_action_supported: true,
        override_present: false,
        override_valid_and_in_scope: false,
        active_use: SafetyValue::Safe,
        patient_in_care: SafetyValue::Safe,
        service_health: SafetyValue::Safe,
        redundancy: SafetyValue::Safe,
        redundancy_reservation_leaves_healthy_member: true,
        additional_sources_verified: true,
        execution_gates_satisfied: true,
    };
    let reg_empty = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-1"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    // 256-byte endpoint_id passes endpoint_id validation (and fails later on revision/window mismatch).
    let res_256 = camp.admit_endpoint_execution_in_ledger(
        &bound_ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant.clone(),
            endpoint_id: &ep_256_str,
            idempotency_key: "idem-256",
            endpoint_scopes: &scope_set,
            lease_epoch: camp.epoch(),
            lease_revision: camp.revision() + 1,
            lease_content_digest: camp.content_digest(),
            endpoint_online: true,
            now_secs: 1_000,
            start_utc_secs: 1_000,
            max_duration_secs: 60,
            safe_stop_margin_secs: 30,
            window_registry: &reg_empty,
            candidate_recovery_plan: camp.recovery_plan(),
            environment: &env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safety_input,
        },
    );
    assert!(matches!(
        res_256,
        Err(PatchError::CampaignRevisionMismatch { .. })
    ));
    // 257-byte endpoint_id is rejected immediately as InvalidField { field: "endpoint_id" }.
    let res_257 = camp.admit_endpoint_execution_in_ledger(
        &bound_ledger,
        &EndpointAdmissionRequest {
            tenant_id: tenant,
            endpoint_id: &ep_257,
            idempotency_key: "idem-257",
            endpoint_scopes: &scope_set,
            lease_epoch: camp.epoch(),
            lease_revision: camp.revision() + 1,
            lease_content_digest: camp.content_digest(),
            endpoint_online: true,
            now_secs: 1_000,
            start_utc_secs: 1_000,
            max_duration_secs: 60,
            safe_stop_margin_secs: 30,
            window_registry: &reg_empty,
            candidate_recovery_plan: camp.recovery_plan(),
            environment: &env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safety_input,
        },
    );
    assert!(matches!(
        res_257,
        Err(PatchError::InvalidField {
            field: "endpoint_id"
        })
    ));
    Ok(())
}

#[test]
fn property_prune_retired_campaign_leaves_unrelated_ledger_entries_unchanged()
-> Result<(), PatchError> {
    let mut rng = SplitMix64::new(0x51a7_c0de_2026_0005);
    let tenants = [
        TenantId::from_bytes([0xb1; 16]),
        TenantId::from_bytes([0xb2; 16]),
    ];

    for trial in 0..16usize {
        let mut ledger = EndpointExecutionLedger::with_fair_share(256, 2)?;
        let mut campaigns = Vec::new();
        for (t_idx, tenant) in tenants.iter().enumerate() {
            for c_idx in 0..2usize {
                let camp_name = format!("camp-{trial}-{c_idx}");
                let rev = 1 + u64::try_from(rng.gen_range_usize(3)).unwrap_or(0);
                let eps = vec![
                    format!("ep-{t_idx}-{c_idx}-a"),
                    format!("ep-{t_idx}-{c_idx}-b"),
                ];
                let mut camp = build_property_campaign(
                    tenant,
                    &camp_name,
                    rev,
                    &eps,
                    u8::try_from((trial * 7 + t_idx * 3 + c_idx + 1) & 0xff).unwrap_or(1),
                )?;
                camp.activate_in_ledger(&mut ledger)?;
                campaigns.push((camp, eps));
            }
        }

        // Populate every campaign with both full terminal records and durable succeeded targets.
        for (idx, (camp, eps)) in campaigns.iter().enumerate() {
            for (e_idx, ep) in eps.iter().enumerate() {
                let key = format!("idk-{idx}-{e_idx}");
                let t = admit_property_endpoint(camp, &ledger, ep, &key)?;
                ledger.record_delivery(
                    camp,
                    ep,
                    &key,
                    camp.epoch(),
                    1_000,
                    EndpointExecutionState::Queued,
                    Some(t),
                )?;
                if (idx + e_idx + trial) % 2 == 0 {
                    let t = admit_property_endpoint(camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Dispatched,
                        Some(t),
                    )?;
                    let t = admit_property_endpoint(camp, &ledger, ep, &key)?;
                    ledger.record_delivery(
                        camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::Applying,
                        Some(t),
                    )?;
                    ledger.record_delivery(
                        camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::VerifiedSucceeded,
                        None,
                    )?;
                } else {
                    ledger.record_delivery(
                        camp,
                        ep,
                        &key,
                        camp.epoch(),
                        1_000,
                        EndpointExecutionState::FailedTerminal,
                        None,
                    )?;
                }
            }
        }

        // Compact one campaign's first endpoint into a tombstone by hitting compaction if desired,
        // then halt and prune one randomly chosen target campaign.
        let target_idx = rng.gen_range_usize(campaigns.len());
        let halt_nonce = format!("nonce-prune-target-{trial:04}-0123456789abcdef");
        campaigns[target_idx]
            .0
            .halt_in_ledger(&mut ledger, 1_200, halt_nonce)?;

        let total_before = ledger.len();
        let target_tenant = campaigns[target_idx].0.tenant_id().clone();
        let target_tenant_before = ledger.tenant_entry_count(&target_tenant);

        let removed = ledger.prune_retired_campaign(&campaigns[target_idx].0)?;
        assert_eq!(removed, campaigns[target_idx].1.len());
        assert_eq!(ledger.len(), total_before - removed);
        assert_eq!(
            ledger.tenant_entry_count(&target_tenant),
            target_tenant_before - removed
        );

        // Every unrelated campaign's records and durable-succeeded locks remain completely intact.
        for (idx, (camp, eps)) in campaigns.iter().enumerate() {
            if idx == target_idx {
                for (e_idx, ep) in eps.iter().enumerate() {
                    let key = format!("idk-{idx}-{e_idx}");
                    assert!(
                        ledger
                            .get(
                                camp.tenant_id(),
                                camp.campaign_id(),
                                camp.revision(),
                                camp.content_digest(),
                                ep,
                                &key,
                            )
                            .is_none()
                    );
                }
            } else {
                for (e_idx, ep) in eps.iter().enumerate() {
                    let key = format!("idk-{idx}-{e_idx}");
                    let expected_state = if (idx + e_idx + trial) % 2 == 0 {
                        EndpointExecutionState::VerifiedSucceeded
                    } else {
                        EndpointExecutionState::FailedTerminal
                    };
                    let rec = ledger.get(
                        camp.tenant_id(),
                        camp.campaign_id(),
                        camp.revision(),
                        camp.content_digest(),
                        ep,
                        &key,
                    );
                    assert_eq!(rec.map(|r| r.state), Some(expected_state));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn public_test_support_durable_anchors_and_archives_compile_and_verify_under_default_tests()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use munio_patch::campaign::{
        DurableRetiredFloorAnchor, InMemoryDurableRetiredFloorAnchor, RetiredCampaignArchive,
    };
    use munio_patch::catalog::{
        DurableRevocationArchive, InMemoryDurableRevocationArchive,
        rotate_channel_revocation_epoch_with_archive,
    };

    struct SimpleArchive(BTreeMap<(TenantId, String), u64>);
    impl RetiredCampaignArchive for SimpleArchive {
        fn archived_high_water_mark(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            Ok(self
                .0
                .get(&(tenant_id.clone(), campaign_id.to_owned()))
                .copied())
        }
    }

    let tenant_id = TenantId::from_bytes([0xd4; 16]);

    // 1. Public test-support InMemoryDurableRetiredFloorAnchor is directly usable from
    //    integration tests without manually passing --all-features.
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "integration-floor-anchor",
    )?);
    let archive = Arc::new(SimpleArchive(BTreeMap::from([(
        (tenant_id.clone(), String::from("camp-offload-it")),
        3,
    )])));
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(archive)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    ledger.record_retired_revision_high_water_mark(tenant_id.clone(), "camp-offload-it", 3)?;
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(
            tenant_id.clone(),
            String::from("camp-offload-it")
        )])?,
        1
    );
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            tenant_id.clone(),
            String::from("camp-offload-it")
        )])?,
        1
    );
    assert_eq!(anchor.floor_count()?, 1);
    assert_eq!(ledger.anchored_tenant_count(), 1);
    assert_eq!(ledger.tracked_anchored_tenant_count()?, 1);

    // 2. Public test-support InMemoryDurableRevocationArchive is directly usable from
    //    integration tests without manually passing --all-features.
    let rev_archive = InMemoryDurableRevocationArchive::new("integration-rev-archive")?;
    let cat_signer = principal("svc:integration-cat-signer")?;
    let cat_keys = signer_keys("it-cat", 0x91);
    let verifier = DeterministicSuiteVerifier;
    let crypto = crypto_ctx(&verifier);
    let auth_cat = [AuthorizedSigner {
        tenant_id: &tenant_id,
        principal_id: &cat_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &cat_keys,
    }];
    let now_secs = 1_760_000_000i64;
    let snap_raw = build_snapshot(&tenant_id, now_secs - 100_000, cat_signer.clone())?;
    let snap_env = sign_envelope(
        SignatureDomain::PatchCatalogSnapshot,
        encode_catalog_snapshot_payload(&snap_raw)?,
        &cat_keys,
    )?;
    let verified_snap = VerifiedCatalogSnapshot::verify(snap_raw, &snap_env, &auth_cat, &crypto)?;

    let mut channels = BTreeMap::from([(
        String::from("prod"),
        ReleaseChannel::new("prod", tenant_id.clone(), 0)?,
    )]);
    let empty_arts = BTreeSet::new();
    let empty_digs = BTreeSet::new();
    let affected = rotate_channel_revocation_epoch_with_archive(
        &mut channels,
        "prod",
        &verified_snap,
        now_secs,
        &[],
        &empty_arts,
        &empty_digs,
        Some(&rev_archive),
    )?;
    assert_eq!(affected, vec![String::from("prod")]);
    assert!(rev_archive.checkpoint(&tenant_id, "prod")?.is_some());
    Ok(())
}

#[test]
fn record_delivery_enforces_private_admission_ticket_across_every_bound_field()
-> Result<(), Box<dyn std::error::Error>> {
    let t_a = TenantId::from_bytes([0xe1; 16]);
    let t_b = TenantId::from_bytes([0xe2; 16]);
    let scope_set = BTreeSet::from([String::from("scope:ticket")]);

    let make_registry = |t: &TenantId,
                         rev_id: &str,
                         windows: Vec<WindowInterval>,
                         eps: &[&str]|
     -> Result<MaintenanceWindowRegistry, PatchError> {
        let mut memberships = BTreeMap::new();
        for ep in eps {
            memberships.insert((*ep).to_owned(), scope_set.clone());
        }
        Ok(MaintenanceWindowRegistry {
            tenant_id: t.clone(),
            window_revision_id: rev_id.to_owned(),
            windows: windows
                .into_iter()
                .map(|interval| ScopedWindow {
                    scope: WindowScopeKey {
                        tenant_id: t.clone(),
                        target_scope: String::from("scope:ticket"),
                    },
                    gate_policy_digest: Sha256Digest::from_bytes([0xaa; 32]),
                    interval,
                })
                .collect(),
            endpoint_scope_memberships: memberships,
            pinned_timezone_digests: BTreeMap::new(),
        })
    };

    let make_campaign = |t: &TenantId,
                         cid: &str,
                         rev: u64,
                         digest_byte: u8,
                         win_rev: &str,
                         win_digest: Sha256Digest,
                         eps: &[&str]|
     -> Result<CampaignRevision, PatchError> {
        let cohort: BTreeSet<String> = eps.iter().map(|s| (*s).to_owned()).collect();
        let cohort_digest = compute_cohort_digest(&cohort)?;
        let gate_policy = GatePolicy {
            min_success_rate: RationalThreshold::new(80, 100)?,
            max_failure_rate: Some(RationalThreshold::new(20, 100)?),
            minimum_sample: 1,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            default_signal_max_age_secs: 300,
            required_signals: vec![RequiredHealthSignal::new("ticket-health", 300)],
        };
        let recovery = RecoveryPlan {
            class: RecoveryClass::Irreversible,
            mechanism: MechanismGuarantee::None,
            support_profile_id: String::from("linux-generic-x86_64"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Irreversible ticket test recovery plan."),
        };
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: cid.to_owned(),
            revision: rev,
            tenant_id: t.clone(),
            catalog_snapshot_id: format!("snap-{cid}-{rev}"),
            artifact_ids: BTreeSet::from([String::from("pkg-ticket")]),
            content_digest: Sha256Digest::from_bytes([digest_byte; 32]),
            recovery_plan: recovery,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy,
                    default_window_revision_id: win_rev.to_owned(),
                    default_window_registry_digest: win_digest,
                },
                wave_cohorts: vec![(cohort, cohort_digest)],
            }],
            strict_stop: true,
            now_secs: 1_000,
        })
    };

    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: false,
        min_battery_percent: 0,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: Some(100),
    };
    let safety_input = SafetyEvaluationInput {
        criticality: DeviceCriticality::Standard,
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        vendor_action_supported: true,
        override_present: false,
        override_valid_and_in_scope: false,
        active_use: SafetyValue::Safe,
        patient_in_care: SafetyValue::Safe,
        service_health: SafetyValue::Safe,
        redundancy: SafetyValue::Safe,
        redundancy_reservation_leaves_healthy_member: true,
        additional_sources_verified: true,
        execution_gates_satisfied: true,
    };

    let admit_with = |camp: &CampaignRevision,
                      ledger: &EndpointExecutionLedger,
                      reg: &MaintenanceWindowRegistry,
                      ep: &str,
                      idem: &str,
                      start: i64|
     -> Result<EndpointAdmissionTicket, PatchError> {
        camp.admit_endpoint_execution_in_ledger(
            ledger,
            &EndpointAdmissionRequest {
                tenant_id: camp.tenant_id().clone(),
                endpoint_id: ep,
                idempotency_key: idem,
                endpoint_scopes: &scope_set,
                lease_epoch: camp.epoch(),
                lease_revision: camp.revision(),
                lease_content_digest: camp.content_digest(),
                endpoint_online: true,
                now_secs: start,
                start_utc_secs: start,
                max_duration_secs: 60,
                safe_stop_margin_secs: 30,
                window_registry: reg,
                candidate_recovery_plan: camp.recovery_plan(),
                environment: &ExecutionEnvironment::PersistentHost,
                power_policy: &power_policy,
                power_state: &power_state,
                safety_input: &safety_input,
            },
        )
    };

    // Primary registry exposes two disjoint maintenance windows so we can mint a valid ticket
    // for window 1 and a separate valid ticket for window 2 on the same campaign.
    let win_1 = WindowInterval::new(1_000, 2_000)?;
    let win_2 = WindowInterval::new(5_000, 6_000)?;
    let reg_primary = make_registry(&t_a, "win-rev-1", vec![win_1, win_2], &["ep-1", "ep-2"])?;
    let reg_primary_digest = compute_window_registry_digest(&reg_primary)?;

    let mut ledger = EndpointExecutionLedger::new();
    let mut camp = make_campaign(
        &t_a,
        "camp-main",
        1,
        0x11,
        "win-rev-1",
        reg_primary_digest,
        &["ep-1", "ep-2"],
    )?;
    camp.activate_in_ledger(&mut ledger)?;

    // 1. Missing ticket (`None`) is rejected on new `Queued` dispatch.
    assert!(matches!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            None,
        ),
        Err(PatchError::InvalidAdmissionTicket { .. })
    ));

    // 2. Wrong tenant ticket is rejected.
    let reg_tb = make_registry(&t_b, "win-rev-1", vec![win_1], &["ep-1"])?;
    let reg_tb_digest = compute_window_registry_digest(&reg_tb)?;
    let mut other_ledger = EndpointExecutionLedger::new();
    let mut camp_tb = make_campaign(
        &t_b,
        "camp-main",
        1,
        0x11,
        "win-rev-1",
        reg_tb_digest,
        &["ep-1"],
    )?;
    camp_tb.activate_in_ledger(&mut other_ledger)?;
    let wrong_tenant_ticket =
        admit_with(&camp_tb, &other_ledger, &reg_tb, "ep-1", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_tenant_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket tenant does not match campaign tenant",
        })
    );

    // 3. Wrong campaign_id ticket is rejected.
    let mut camp_other_id = make_campaign(
        &t_a,
        "camp-other",
        1,
        0x11,
        "win-rev-1",
        reg_primary_digest,
        &["ep-1", "ep-2"],
    )?;
    camp_other_id.activate_in_ledger(&mut other_ledger)?;
    let wrong_cid_ticket = admit_with(
        &camp_other_id,
        &other_ledger,
        &reg_primary,
        "ep-1",
        "idem-1",
        1_100,
    )?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_cid_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket campaign_id does not match campaign",
        })
    );

    // 4. Wrong campaign_revision ticket is rejected.
    let mut camp_rev2 = make_campaign(
        &t_a,
        "camp-main",
        2,
        0x11,
        "win-rev-1",
        reg_primary_digest,
        &["ep-1", "ep-2"],
    )?;
    camp_rev2.activate_in_ledger(&mut other_ledger)?;
    let wrong_rev_ticket = admit_with(
        &camp_rev2,
        &other_ledger,
        &reg_primary,
        "ep-1",
        "idem-1",
        1_100,
    )?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_rev_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket revision does not match campaign revision",
        })
    );

    // 5. Wrong content_digest ticket is rejected.
    let mut digest_ledger = EndpointExecutionLedger::new();
    let mut camp_other_digest = make_campaign(
        &t_a,
        "camp-main",
        1,
        0x22,
        "win-rev-1",
        reg_primary_digest,
        &["ep-1", "ep-2"],
    )?;
    camp_other_digest.activate_in_ledger(&mut digest_ledger)?;
    let wrong_digest_ticket = admit_with(
        &camp_other_digest,
        &digest_ledger,
        &reg_primary,
        "ep-1",
        "idem-1",
        1_100,
    )?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_digest_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket content_digest does not match campaign content digest",
        })
    );

    // 6. Wrong endpoint_id and wrong idempotency_key tickets are rejected.
    let wrong_ep_ticket = admit_with(&camp, &ledger, &reg_primary, "ep-2", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_ep_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket endpoint_id does not match target endpoint",
        })
    );
    let wrong_idem_ticket = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-other", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_idem_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket idempotency_key does not match execution key",
        })
    );

    // 7. Wrong window_revision_id ticket is rejected.
    let reg_win2 = make_registry(&t_a, "win-rev-2", vec![win_1], &["ep-1", "ep-2"])?;
    let reg_win2_digest = compute_window_registry_digest(&reg_win2)?;
    let mut win_ledger = EndpointExecutionLedger::new();
    let mut camp_win2 = make_campaign(
        &t_a,
        "camp-main",
        1,
        0x11,
        "win-rev-2",
        reg_win2_digest,
        &["ep-1", "ep-2"],
    )?;
    camp_win2.activate_in_ledger(&mut win_ledger)?;
    let wrong_win_rev_ticket =
        admit_with(&camp_win2, &win_ledger, &reg_win2, "ep-1", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_win_rev_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window revision does not match active wave",
        })
    );

    // Same window_revision_id but different window_registry_digest ticket is rejected.
    let reg_alt_digest = make_registry(
        &t_a,
        "win-rev-1",
        vec![WindowInterval::new(1_000, 3_000)?],
        &["ep-1", "ep-2"],
    )?;
    let reg_alt_digest_hash = compute_window_registry_digest(&reg_alt_digest)?;
    let mut alt_digest_ledger = EndpointExecutionLedger::new();
    let mut camp_alt_digest = make_campaign(
        &t_a,
        "camp-main",
        1,
        0x11,
        "win-rev-1",
        reg_alt_digest_hash,
        &["ep-1", "ep-2"],
    )?;
    camp_alt_digest.activate_in_ledger(&mut alt_digest_ledger)?;
    let wrong_win_digest_ticket = admit_with(
        &camp_alt_digest,
        &alt_digest_ledger,
        &reg_alt_digest,
        "ep-1",
        "idem-1",
        1_100,
    )?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(wrong_win_digest_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window registry digest does not match active wave",
        })
    );

    // Temporal enforcement: ticket cannot be consumed before `not_before_secs`, past
    // `not_after_secs` (window end - duration - safe_stop_margin = 1_910), or once closed.
    let temporal_ticket_early = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_099,
            EndpointExecutionState::Queued,
            Some(temporal_ticket_early),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket cannot be consumed before issuance",
        })
    );
    let temporal_ticket_late = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_100)?;
    assert_eq!(temporal_ticket_late.not_after_secs(), 1_910);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_911,
            EndpointExecutionState::Queued,
            Some(temporal_ticket_late),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket has expired past latest fit start",
        })
    );
    let temporal_ticket_closed = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            2_000,
            EndpointExecutionState::Queued,
            Some(temporal_ticket_closed),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket maintenance window has closed",
        })
    );

    // 9. Valid ticket for the first window admits `Queued` and persists `admitted_window = win_1`,
    //    `admitted_window_revision_id`, and `admitted_window_registry_digest`.
    let stale_epoch_ticket = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_100)?;
    let good_ticket_1 = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Queued,
            Some(good_ticket_1),
        )?,
        DeliveryOutcome::AcceptedNew
    );
    let rec = ledger
        .get(
            &t_a,
            "camp-main",
            1,
            camp.content_digest(),
            "ep-1",
            "idem-1",
        )
        .ok_or("missing queued record")?;
    assert_eq!(rec.admitted_window, win_1);
    assert_eq!(rec.admitted_window_revision_id, "win-rev-1");
    assert_eq!(rec.admitted_window_registry_digest, reg_primary_digest);

    // 10. Exact same-state, same-epoch `Queued` replay returns `Deduplicated` with `None` even
    //     after the window closes, rejects an optional ticket bound to `win_2`, while advancing
    //     to `Dispatched` still requires a fresh, in-bounds ticket bound to `win_1`.
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            9_000,
            EndpointExecutionState::Queued,
            None,
        )?,
        DeliveryOutcome::Deduplicated
    );
    let win2_ticket_for_dedup = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 5_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_100,
            EndpointExecutionState::Queued,
            Some(win2_ticket_for_dedup),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    assert!(matches!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_100,
            EndpointExecutionState::Dispatched,
            None,
        ),
        Err(PatchError::InvalidAdmissionTicket { .. })
    ));
    let win2_ticket_for_dispatch =
        admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 5_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_100,
            EndpointExecutionState::Dispatched,
            Some(win2_ticket_for_dispatch),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );

    // 11. Stale epoch ticket (minted at epoch 1) is rejected after pause + reactivate (epoch 2).
    camp.pause_in_ledger(
        &mut ledger,
        1_200,
        String::from("a1b2c3d4e5f60718293a4b5c6d7e8f90"),
    )?;
    camp.activate_in_ledger(&mut ledger)?;
    assert_eq!(camp.epoch(), 2);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_250,
            EndpointExecutionState::Dispatched,
            Some(stale_epoch_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket epoch does not match presented campaign epoch",
        })
    );

    // 12. Fresh epoch-2 ticket for `win_1` advances `Dispatched` -> `Applying`, while terminal
    //     states reject mismatched optional tickets and accept `None` or a matching ticket.
    let epoch2_dispatch = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_250)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_250,
            EndpointExecutionState::Dispatched,
            Some(epoch2_dispatch),
        )?,
        DeliveryOutcome::Transitioned
    );
    let epoch2_apply = admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_250)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            1_250,
            EndpointExecutionState::Applying,
            Some(epoch2_apply),
        )?,
        DeliveryOutcome::Transitioned
    );
    let mismatched_terminal_ticket =
        admit_with(&camp, &ledger, &reg_primary, "ep-2", "idem-1", 1_250)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(mismatched_terminal_ticket),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket endpoint_id does not match target endpoint",
        })
    );
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_000,
            EndpointExecutionState::FailedTerminal,
            None,
        )?,
        DeliveryOutcome::Transitioned
    );

    // Compact into a tombstone and verify tombstone dedup/transition preserve window binding.
    assert_eq!(ledger.compact_terminal_records_for_tenant(&t_a), 1);
    let mismatched_tombstone_dedup =
        admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 5_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_100,
            EndpointExecutionState::FailedTerminal,
            Some(mismatched_tombstone_dedup),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    let mismatched_tombstone_recov =
        admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 5_100)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_100,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(mismatched_tombstone_recov),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    let matching_tombstone_recov =
        admit_with(&camp, &ledger, &reg_primary, "ep-1", "idem-1", 1_250)?;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-1",
            camp.epoch(),
            5_100,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(matching_tombstone_recov),
        )?,
        DeliveryOutcome::Transitioned
    );

    // 13. Post-promotion optional ticket verification: after ring 0 (`win-rev-1`) promotes to
    //     ring 1 (`win-rev-2`, different registry digest), late reporting for a ring-0 execution
    //     rejects a ticket from a different window revision/digest and accepts the original
    //     ring-0 ticket or `None` (both on live records and compacted tombstones).
    let cohort_r0 = BTreeSet::from([String::from("ep-1"), String::from("ep-2")]);
    let cohort_r0_digest = compute_cohort_digest(&cohort_r0)?;
    let cohort_r1 = BTreeSet::from([String::from("ep-3")]);
    let cohort_r1_digest = compute_cohort_digest(&cohort_r1)?;
    let reg_r1 = make_registry(&t_a, "win-rev-2", vec![win_1], &["ep-1", "ep-2", "ep-3"])?;
    let reg_r1_digest = compute_window_registry_digest(&reg_r1)?;
    let gate_policy_promo = GatePolicy {
        min_success_rate: RationalThreshold::new(50, 100)?,
        max_failure_rate: Some(RationalThreshold::new(50, 100)?),
        minimum_sample: 1,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 300,
        default_signal_max_age_secs: 300,
        required_signals: vec![RequiredHealthSignal::new("h", 300)],
    };
    let mut promo_ledger = EndpointExecutionLedger::new();
    let mut promo_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-promo-binding"),
        revision: 1,
        tenant_id: t_a.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: Sha256Digest::from_bytes([0x33; 32]),
        recovery_plan: RecoveryPlan {
            class: RecoveryClass::Restore,
            mechanism: MechanismGuarantee::AtomicImage,
            support_profile_id: String::from("sp-1"),
            reversal_fixture: None,
            max_fixture_age_secs: None,
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("op"),
        },
        ring_specs: vec![
            RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy_promo.clone(),
                    default_window_revision_id: String::from("win-rev-1"),
                    default_window_registry_digest: reg_primary_digest,
                },
                wave_cohorts: vec![(cohort_r0, cohort_r0_digest)],
            },
            RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r1"),
                    gate_policy: gate_policy_promo,
                    default_window_revision_id: String::from("win-rev-2"),
                    default_window_registry_digest: reg_r1_digest,
                },
                wave_cohorts: vec![(cohort_r1, cohort_r1_digest)],
            },
        ],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    promo_camp.activate_in_ledger(&mut promo_ledger)?;

    // Complete `ep-1` in ring 0 and leave `ep-2` in `RebootPending` under `win-rev-1`.
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let t = admit_with(
            &promo_camp,
            &promo_ledger,
            &reg_primary,
            "ep-1",
            "idem-promo-one",
            1_100,
        )?;
        promo_ledger.record_delivery(
            &promo_camp,
            "ep-1",
            "idem-promo-one",
            1,
            1_100,
            st,
            Some(t),
        )?;
    }
    promo_ledger.record_delivery(
        &promo_camp,
        "ep-1",
        "idem-promo-one",
        1,
        1_100,
        EndpointExecutionState::VerifiedSucceeded,
        None,
    )?;
    let ep2_orig_ticket = admit_with(
        &promo_camp,
        &promo_ledger,
        &reg_primary,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    let ep2_saved_ticket = admit_with(
        &promo_camp,
        &promo_ledger,
        &reg_primary,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    let ep2_saved_tomb_ticket = admit_with(
        &promo_camp,
        &promo_ledger,
        &reg_primary,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    promo_ledger.record_delivery(
        &promo_camp,
        "ep-2",
        "idem-promo-two",
        1,
        1_100,
        EndpointExecutionState::Queued,
        Some(ep2_orig_ticket),
    )?;
    let ep2_disp_ticket = admit_with(
        &promo_camp,
        &promo_ledger,
        &reg_primary,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    promo_ledger.record_delivery(
        &promo_camp,
        "ep-2",
        "idem-promo-two",
        1,
        1_100,
        EndpointExecutionState::Dispatched,
        Some(ep2_disp_ticket),
    )?;
    let ep2_apply_ticket = admit_with(
        &promo_camp,
        &promo_ledger,
        &reg_primary,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    promo_ledger.record_delivery(
        &promo_camp,
        "ep-2",
        "idem-promo-two",
        1,
        1_100,
        EndpointExecutionState::Applying,
        Some(ep2_apply_ticket),
    )?;
    promo_ledger.record_delivery(
        &promo_camp,
        "ep-2",
        "idem-promo-two",
        1,
        1_100,
        EndpointExecutionState::RebootPending,
        None,
    )?;

    // Promote ring 0 -> ring 1 (`win-rev-2`, `reg_r1_digest`).
    let sig_1 = [HealthSignalObservation {
        signal_id: "h",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let _ = promo_camp.evaluate_active_ring_gate_from_ledger(
        &mut promo_ledger,
        1_100,
        &sig_1,
        &BTreeMap::new(),
        "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    )?;
    let sig_2 = [HealthSignalObservation {
        signal_id: "h",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_160,
    }];
    let eval = promo_camp.evaluate_active_ring_gate_from_ledger(
        &mut promo_ledger,
        1_160,
        &sig_2,
        &BTreeMap::new(),
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    )?;
    assert!(matches!(eval.decision, GateDecision::Promote { .. }));
    assert_eq!(promo_camp.active_ring_index(), 1);

    // Mint a ticket for `ep-2` under a matching campaign pinned to `win-rev-2` / `reg_r1_digest`.
    let mut r1_rev_ledger = EndpointExecutionLedger::new();
    let mut r1_rev_camp = make_campaign(
        &t_a,
        "camp-promo-binding",
        1,
        0x33,
        "win-rev-2",
        reg_r1_digest,
        &["ep-2"],
    )?;
    r1_rev_camp.activate_in_ledger(&mut r1_rev_ledger)?;
    let wrong_rev_post_promo = admit_with(
        &r1_rev_camp,
        &r1_rev_ledger,
        &reg_r1,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    assert_eq!(
        promo_ledger.record_delivery(
            &promo_camp,
            "ep-2",
            "idem-promo-two",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(wrong_rev_post_promo),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window revision does not match recorded execution binding",
        })
    );
    // Original ring-0 ticket still verifies cleanly after promotion to ring 1!
    assert_eq!(
        promo_ledger.record_delivery(
            &promo_camp,
            "ep-2",
            "idem-promo-two",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(ep2_saved_ticket),
        )?,
        DeliveryOutcome::Transitioned
    );
    // Compact and verify the tombstone preserves the original `win-rev-1` binding after promotion.
    assert_eq!(promo_ledger.compact_terminal_records_for_tenant(&t_a), 2);
    let wrong_rev_post_promo_tomb = admit_with(
        &r1_rev_camp,
        &r1_rev_ledger,
        &reg_r1,
        "ep-2",
        "idem-promo-two",
        1_100,
    )?;
    assert_eq!(
        promo_ledger.record_delivery(
            &promo_camp,
            "ep-2",
            "idem-promo-two",
            1,
            5_000,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(wrong_rev_post_promo_tomb),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window revision does not match recorded execution binding",
        })
    );
    assert_eq!(
        promo_ledger.record_delivery(
            &promo_camp,
            "ep-2",
            "idem-promo-two",
            1,
            5_000,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(ep2_saved_tomb_ticket),
        )?,
        DeliveryOutcome::Transitioned
    );
    Ok(())
}

#[test]
fn window_registry_bounds_enforced_at_exact_n_and_n_plus_one() -> Result<(), PatchError> {
    let tenant = TenantId::from_bytes([0xf1; 16]);
    let policy_digest = Sha256Digest::from_bytes([0xab; 32]);
    let base_window = |idx: usize| -> Result<ScopedWindow, PatchError> {
        let start = 1_000 + i64::try_from(idx).unwrap_or(0) * 10;
        Ok(ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant.clone(),
                target_scope: format!("scope:{idx}"),
            },
            gate_policy_digest: policy_digest,
            interval: WindowInterval::new(start, start + 5)?,
        })
    };

    // 1. `window_revision_id`: exact MAX_WINDOW_REVISION_ID_BYTES vs +1.
    let reg_rev_exact = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: "r".repeat(MAX_WINDOW_REVISION_ID_BYTES),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_rev_exact)?;
    let mut reg_rev_over = reg_rev_exact;
    reg_rev_over.window_revision_id.push('x');
    assert_eq!(
        compute_window_registry_digest(&reg_rev_over),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "window_revision_id_bytes",
            limit: MAX_WINDOW_REVISION_ID_BYTES,
            observed: MAX_WINDOW_REVISION_ID_BYTES + 1,
        })
    );

    // 2. `windows`: exact MAX_WINDOW_REGISTRY_WINDOWS vs +1.
    let mut windows = Vec::with_capacity(MAX_WINDOW_REGISTRY_WINDOWS + 1);
    for i in 0..MAX_WINDOW_REGISTRY_WINDOWS {
        windows.push(base_window(i)?);
    }
    let mut reg_windows = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-windows"),
        windows,
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_windows)?;
    reg_windows
        .windows
        .push(base_window(MAX_WINDOW_REGISTRY_WINDOWS)?);
    assert_eq!(
        compute_window_registry_digest(&reg_windows),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "windows",
            limit: MAX_WINDOW_REGISTRY_WINDOWS,
            observed: MAX_WINDOW_REGISTRY_WINDOWS + 1,
        })
    );

    // 3. `endpoint_scope_memberships` endpoints: exact MAX_WINDOW_REGISTRY_ENDPOINTS vs +1.
    let single_scope = BTreeSet::from([String::from("s:0")]);
    let mut ep_map = BTreeMap::new();
    for i in 0..MAX_WINDOW_REGISTRY_ENDPOINTS {
        ep_map.insert(format!("ep-{i:05}"), single_scope.clone());
    }
    let mut reg_eps = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-eps"),
        windows: Vec::new(),
        endpoint_scope_memberships: ep_map,
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_eps)?;
    reg_eps.endpoint_scope_memberships.insert(
        format!("ep-{MAX_WINDOW_REGISTRY_ENDPOINTS:05}"),
        single_scope,
    );
    assert_eq!(
        compute_window_registry_digest(&reg_eps),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "endpoint_scope_memberships",
            limit: MAX_WINDOW_REGISTRY_ENDPOINTS,
            observed: MAX_WINDOW_REGISTRY_ENDPOINTS + 1,
        })
    );

    // 4. `scopes_per_endpoint`: exact MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT vs +1.
    let mut max_scopes = BTreeSet::new();
    for i in 0..MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT {
        max_scopes.insert(format!("sc:{i:03}"));
    }
    let mut reg_scopes = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-scopes"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::from([(String::from("ep-0"), max_scopes.clone())]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_scopes)?;
    let mut over_scopes = max_scopes.clone();
    over_scopes.insert(format!("sc:{MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT:03}"));
    reg_scopes
        .endpoint_scope_memberships
        .insert(String::from("ep-0"), over_scopes);
    assert_eq!(
        compute_window_registry_digest(&reg_scopes),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "scopes_per_endpoint",
            limit: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT,
            observed: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT + 1,
        })
    );

    // 5. `total_scope_memberships`: exact MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS vs +1
    //    (256 endpoints * 64 scopes = 16_384; adding 1 more endpoint with 1 scope = 16_385).
    let full_ep_count =
        MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS / MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT;
    let mut total_map = BTreeMap::new();
    for i in 0..full_ep_count {
        total_map.insert(format!("ep-{i:04}"), max_scopes.clone());
    }
    let mut reg_total = MaintenanceWindowRegistry {
        tenant_id: tenant.clone(),
        window_revision_id: String::from("win-bound-total"),
        windows: Vec::new(),
        endpoint_scope_memberships: total_map,
        pinned_timezone_digests: BTreeMap::new(),
    };
    let _ = compute_window_registry_digest(&reg_total)?;
    reg_total.endpoint_scope_memberships.insert(
        String::from("ep-extra"),
        BTreeSet::from([String::from("sc:extra")]),
    );
    assert_eq!(
        compute_window_registry_digest(&reg_total),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "total_scope_memberships",
            limit: MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS,
            observed: MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS + 1,
        })
    );

    // 6. `pinned_timezone_digests`: exact MAX_WINDOW_REGISTRY_PINNED_TIMEZONES vs +1, also
    //    verified through `resolve_pinned_window_instants`.
    let mut tz = PinnedTimezoneRules {
        timezone_id: String::from("tz-000"),
        timezone_rules_digest: Sha256Digest::from_bytes([0u8; 32]),
        base_offset_secs: 0,
        transitions: Vec::new(),
    };
    let tz_digest = compute_pinned_timezone_rules_digest(&tz)?;
    tz.timezone_rules_digest = tz_digest;
    let mut tz_map = BTreeMap::new();
    for i in 0..MAX_WINDOW_REGISTRY_PINNED_TIMEZONES {
        tz_map.insert(format!("tz-{i:03}"), tz_digest);
    }
    let mut reg_tz = MaintenanceWindowRegistry {
        tenant_id: tenant,
        window_revision_id: String::from("win-bound-tz"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: tz_map,
    };
    let _ = compute_window_registry_digest(&reg_tz)?;
    let resolved_tz = reg_tz.resolve_pinned_window_instants(&[1_000], &tz)?;
    assert_eq!(resolved_tz.len(), 1);
    assert_eq!(resolved_tz[0].resolution, InstantResolution::Unique);
    assert_eq!(resolved_tz[0].utc_epoch_secs, 1_000);
    reg_tz.pinned_timezone_digests.insert(
        format!("tz-{MAX_WINDOW_REGISTRY_PINNED_TIMEZONES:03}"),
        tz_digest,
    );
    assert_eq!(
        compute_window_registry_digest(&reg_tz),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "pinned_timezone_digests",
            limit: MAX_WINDOW_REGISTRY_PINNED_TIMEZONES,
            observed: MAX_WINDOW_REGISTRY_PINNED_TIMEZONES + 1,
        })
    );
    assert_eq!(
        reg_tz.resolve_pinned_window_instants(&[1_000], &tz),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "pinned_timezone_digests",
            limit: MAX_WINDOW_REGISTRY_PINNED_TIMEZONES,
            observed: MAX_WINDOW_REGISTRY_PINNED_TIMEZONES + 1,
        })
    );
    Ok(())
}
