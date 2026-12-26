use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
use munio_crypto::verify::CoSignatureEnvelope;
use munio_evidence::verifier::MAX_SIGNATURE_VALUE_BYTES;
use munio_kernel::device_safety::{SafetyDecision, SafetyEvaluationInput};
use munio_kernel::gate::{
    CohortSummary, GateDecision, GateError, GateObservation, GatePolicy, MAX_HEALTH_SIGNALS,
};
use munio_kernel::window::{PinnedTimezoneRules, ScopedWindow, WindowError, WindowInterval};

use crate::catalog::{AuthorizedSigner, PatchCryptoContext, SignerPurpose};
use crate::error::PatchError;
use crate::recovery::RecoveryPlan;

use super::archive::{
    FloorAnchorMigrationFence, FloorAnchorMigrationState, SafetyStopRetirementCheck,
};
use super::evidence::{EvidenceSignatureFields, build_patch_compliance_evidence_object};
use super::ledger::{CampaignAuthorityState, CampaignIdentityKey};
use super::revision::failure_threshold_breached;

use munio_evidence::base64::decode_standard;
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
    SignatureVerificationState, verify_evidence_authenticated,
};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyGateBlockReason, SafetyValue, TargetSelection,
};
use munio_kernel::gate::{
    CohortCounts, GateHaltReason, HealthPredicateStatus, HealthSignalObservation,
    RationalThreshold, RequiredHealthSignal,
};
use munio_kernel::window::{InstantResolution, TzTransition, WindowScopeKey};

use crate::catalog::test_crypto::{
    DeterministicPatchVerifier, sign_envelope, signer_keys, test_crypto_context,
};
use crate::recovery::{
    MechanismGuarantee, RecoveryClass, ReversalFixtureAttestation, VerifiedReversalFixture,
    encode_reversal_fixture_payload,
};

use super::*;

const DEFAULT_CONTENT_DIGEST_BYTE: u8 = 0x55;
const NONCE_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const NONCE_B: &str = "19f8e7d6c5b4a39281706f5e4d3c2b1a";
const NONCE_C: &str = "8a7b6c5d4e3f20192837465564738291";
const NONCE_D: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const NONCE_E: &str = "7c8d9e0f1a2b3c4d5e6f708192a3b4c5";
const NONCE_WRONG: &str = "fedcba98765432100123456789abcdef";

fn default_content_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([DEFAULT_CONTENT_DIGEST_BYTE; 32])
}

fn default_admitted_window() -> WindowInterval {
    WindowInterval {
        start_utc: 1_000,
        end_utc: 2_000,
    }
}

fn test_admission_ticket(
    campaign: &CampaignRevision,
    endpoint_id: &str,
    idempotency_key: &str,
    epoch: u64,
) -> EndpointAdmissionTicket {
    let (window_revision_id, window_registry_digest) = campaign.active_wave().map_or_else(
        || {
            (
                String::from("win-test"),
                Sha256Digest::from_bytes([0u8; 32]),
            )
        },
        |wave| {
            (
                wave.window_revision_id().to_owned(),
                wave.window_registry_digest(),
            )
        },
    );
    let window = default_admitted_window();
    EndpointAdmissionTicket {
        tenant_id: campaign.tenant_id().clone(),
        campaign_id: campaign.campaign_id().to_owned(),
        campaign_revision: campaign.revision(),
        content_digest: campaign.content_digest(),
        endpoint_id: endpoint_id.to_owned(),
        idempotency_key: idempotency_key.to_owned(),
        campaign_epoch: epoch,
        window_revision_id,
        window_registry_digest,
        window,
        issued_at_secs: window.start_utc,
        not_before_secs: window.start_utc,
        not_after_secs: window.end_utc - 1,
    }
}

fn test_record_delivery(
    ledger: &mut EndpointExecutionLedger,
    campaign: &CampaignRevision,
    endpoint_id: &str,
    idempotency_key: &str,
    presented_epoch: u64,
    next_state: EndpointExecutionState,
) -> Result<DeliveryOutcome, PatchError> {
    let ticket = next_state
        .is_forward_dispatch_state()
        .then(|| test_admission_ticket(campaign, endpoint_id, idempotency_key, presented_epoch));
    ledger.record_delivery(
        campaign,
        endpoint_id,
        idempotency_key,
        presented_epoch,
        1_100,
        next_state,
        ticket,
    )
}

fn tenant() -> TenantId {
    TenantId::from_bytes([0x22; 16])
}

fn principal(name: &str) -> Result<PrincipalId, PatchError> {
    PrincipalId::parse(name).map_err(|_| PatchError::InvalidField { field: "principal" })
}

fn memberships(entries: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
    entries
        .iter()
        .map(|(ep, scopes)| {
            (
                (*ep).to_owned(),
                scopes.iter().map(|s| (*s).to_owned()).collect(),
            )
        })
        .collect()
}

fn valid_recovery(expires: Option<i64>) -> Result<RecoveryPlan, PatchError> {
    valid_recovery_for_digest(expires, default_content_digest())
}

fn valid_recovery_for_digest(
    expires: Option<i64>,
    content_digest: Sha256Digest,
) -> Result<RecoveryPlan, PatchError> {
    valid_recovery_for_tenant_and_digest(tenant(), expires, content_digest)
}

fn valid_recovery_for_tenant_and_digest(
    t: TenantId,
    expires: Option<i64>,
    content_digest: Sha256Digest,
) -> Result<RecoveryPlan, PatchError> {
    let mechanism = if expires.is_some() {
        MechanismGuarantee::UninstallWindowed
    } else {
        MechanismGuarantee::AtomicImage
    };
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let fixture_signer = principal("svc:reversal-lab")?;
    let keys = signer_keys("reversal-lab", 0x33);
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &fixture_signer,
        purpose: SignerPurpose::ReversalFixture,
        trusted_keys: &keys,
    }];
    let att = ReversalFixtureAttestation {
        tenant_id: t.clone(),
        fixture_id: String::from("rev-1"),
        fixture_digest: Sha256Digest::from_bytes([0x33; 32]),
        content_digest,
        mechanism,
        support_profile_id: String::from("linux-systemd-x86_64"),
        signer_id: fixture_signer.clone(),
        verified_at_secs: 900,
    };
    let env = sign_envelope(
        SignatureDomain::PatchReversalFixture,
        encode_reversal_fixture_payload(&att)?,
        &keys,
    )?;
    let verified = VerifiedReversalFixture::verify(att, &env, &auth, &crypto)?;
    Ok(RecoveryPlan {
        class: RecoveryClass::TestedReversal,
        mechanism,
        support_profile_id: String::from("linux-systemd-x86_64"),
        reversal_fixture: Some(verified),
        uninstall_window_expires_at_secs: expires,
        max_fixture_age_secs: None,
        operator_instructions: String::from("Rollback to previous deployment."),
    })
}

fn build_active_campaign_with_params(
    campaign_id: &str,
    revision: u64,
    t: TenantId,
    content_digest: Sha256Digest,
    endpoints: &[&str],
) -> Result<CampaignRevision, PatchError> {
    let tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let specs = [RingBuildSpec {
        template: tpl,
        wave_cohorts: vec![cohort_with_digest(endpoints)?],
    }];
    let recovery = valid_recovery_for_tenant_and_digest(t.clone(), None, content_digest)?;
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: campaign_id.to_owned(),
        revision,
        tenant_id: t,
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest,
        recovery_plan: recovery,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;
    Ok(camp)
}

fn gate_policy() -> GatePolicy {
    GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 90,
            denominator: 100,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 10,
            denominator: 100,
        }),
        minimum_sample: 2,
        required_soak_secs: 300,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("agent-health"),
            max_age_secs: 600,
        }],
    }
}

fn cohort_with_digest(endpoints: &[&str]) -> Result<(BTreeSet<String>, Sha256Digest), PatchError> {
    let set: BTreeSet<String> = endpoints.iter().map(|s| (*s).to_owned()).collect();
    let digest = compute_cohort_digest(&set)?;
    Ok((set, digest))
}

fn build_multi_wave_campaign() -> Result<CampaignRevision, PatchError> {
    let mut tpl_canary = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let tpl_broad = RingTemplate {
        name: String::from("broad"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-2"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa2; 32]),
    };
    let specs = [
        RingBuildSpec {
            template: tpl_canary.clone(),
            wave_cohorts: vec![
                cohort_with_digest(&["ep-1", "ep-2"])?,
                cohort_with_digest(&["ep-3", "ep-4"])?,
            ],
        },
        RingBuildSpec {
            template: tpl_broad,
            wave_cohorts: vec![cohort_with_digest(&["ep-5", "ep-6"])?],
        },
    ];

    let campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-2026-12"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;

    // Mutating the original template after creation proves copy-by-value semantics.
    tpl_canary.name = String::from("mutated");
    assert_eq!(campaign.rings()[0].name(), "canary");
    Ok(campaign)
}

fn build_campaign_for_registry(
    registry: &MaintenanceWindowRegistry,
    recovery: RecoveryPlan,
) -> Result<CampaignRevision, PatchError> {
    let registry_digest = compute_window_registry_digest(registry)?;
    let tpl_canary = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: registry.window_revision_id.clone(),
        default_window_registry_digest: registry_digest,
    };
    let specs = [RingBuildSpec {
        template: tpl_canary,
        wave_cohorts: vec![
            cohort_with_digest(&["ep-1", "ep-2"])?,
            cohort_with_digest(&["ep-3", "ep-4"])?,
        ],
    }];
    let mut campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-2026-12"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    campaign.activate()?;
    Ok(campaign)
}

fn verify_pause_receipt(receipt: PauseReceipt) -> Result<VerifiedPauseReceipt, PatchError> {
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let keys = signer_keys("endpoint", 0x81);
    let t = receipt.tenant_id.clone();
    let signer_id = receipt.signer_id.clone();
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer_id,
        purpose: SignerPurpose::PauseReceipt,
        trusted_keys: &keys,
    }];
    let payload = encode_pause_receipt_payload(&receipt)?;
    let env = sign_envelope(SignatureDomain::PatchPauseReceipt, payload, &keys)?;
    VerifiedPauseReceipt::verify(receipt, &env, &authorized, &crypto)
}

#[test]
fn environment_power_and_reboot_guards_enforce_boundaries() -> Result<(), PatchError> {
    assert_eq!(
        ExecutionEnvironment::PersistentHost.check_patch_preconditions(),
        Ok(())
    );
    assert_eq!(
        ExecutionEnvironment::NonPersistentVdi.check_patch_preconditions(),
        Err(PatchError::ImmutableWorkloadRequiresImageRoll)
    );
    assert_eq!(
        ExecutionEnvironment::ImmutableContainerNode.check_patch_preconditions(),
        Err(PatchError::ImmutableWorkloadRequiresImageRoll)
    );

    let cluster_ok = ExecutionEnvironment::ClusterMember {
        cluster_id: String::from("sql-ha-01"),
        healthy_peers_remaining: 2,
        min_healthy_peers: 2,
        drain_verified: true,
    };
    assert_eq!(cluster_ok.check_patch_preconditions(), Ok(()));

    for bad in [
        ExecutionEnvironment::ClusterMember {
            cluster_id: String::from(" "),
            healthy_peers_remaining: 2,
            min_healthy_peers: 1,
            drain_verified: true,
        },
        ExecutionEnvironment::ClusterMember {
            cluster_id: String::from("sql-ha-01"),
            healthy_peers_remaining: 2,
            min_healthy_peers: 1,
            drain_verified: false,
        },
        ExecutionEnvironment::ClusterMember {
            cluster_id: String::from("sql-ha-01"),
            healthy_peers_remaining: 0,
            min_healthy_peers: 0,
            drain_verified: true,
        },
    ] {
        assert!(matches!(
            bad.check_patch_preconditions(),
            Err(PatchError::ClusterSafetyPreconditionFailed { .. })
        ));
    }

    let pw_policy = PowerWakePolicy {
        allow_wake_on_lan: false,
        require_ac_power: false,
        min_battery_percent: 50,
    };
    assert!(matches!(
        check_power_wake_guard(
            &pw_policy,
            &EndpointPowerState {
                is_awake: false,
                on_ac_power: true,
                battery_percent: None,
            },
        ),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert!(matches!(
        check_power_wake_guard(
            &pw_policy,
            &EndpointPowerState {
                is_awake: true,
                on_ac_power: false,
                battery_percent: Some(49),
            },
        ),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert_eq!(
        check_power_wake_guard(
            &pw_policy,
            &EndpointPowerState {
                is_awake: true,
                on_ac_power: false,
                battery_percent: Some(50),
            },
        ),
        Ok(())
    );
    let ac_only = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 20,
    };
    assert!(matches!(
        check_power_wake_guard(
            &ac_only,
            &EndpointPowerState {
                is_awake: false,
                on_ac_power: false,
                battery_percent: Some(100),
            },
        ),
        Err(PatchError::PowerGuardBlocked { .. })
    ));

    let reboot = RebootDeadlinePolicy {
        deadline_utc_secs: 10_000,
        grace_period_secs: 600,
        max_user_deferrals: 2,
        active_hours: ActiveHoursWindow::Range {
            start_hour: 8,
            end_hour: 18,
        },
        expedite: false,
    };
    assert_eq!(
        evaluate_reboot_action(&reboot, 10_000, 10, 0, true),
        Ok(RebootAction::ForceRebootAtDeadline)
    );
    assert_eq!(
        evaluate_reboot_action(&reboot, 9_500, 10, 0, true),
        Ok(RebootAction::GracePeriodWarning {
            remaining_secs: 500
        })
    );
    assert_eq!(
        evaluate_reboot_action(&reboot, 5_000, 10, 0, true),
        Ok(RebootAction::DeferAllowed {
            remaining_deferrals: 1
        })
    );
    assert_eq!(
        evaluate_reboot_action(&reboot, 5_000, 10, 2, true),
        Ok(RebootAction::WaitOutsideActiveHours)
    );
    assert_eq!(
        evaluate_reboot_action(&reboot, 5_000, 22, 2, true),
        Ok(RebootAction::RebootNow)
    );
    assert_eq!(
        evaluate_reboot_action(&reboot, 5_000, 24, 0, false),
        Err(PatchError::InvalidField { field: "hour" })
    );

    let overnight = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 22,
            end_hour: 6,
        },
        ..reboot
    };
    assert_eq!(
        evaluate_reboot_action(&overnight, 5_000, 2, 2, false),
        Ok(RebootAction::WaitOutsideActiveHours)
    );
    assert_eq!(
        evaluate_reboot_action(&overnight, 5_000, 12, 2, false),
        Ok(RebootAction::RebootNow)
    );

    let disabled_hours = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Disabled,
        ..reboot
    };
    assert_eq!(
        evaluate_reboot_action(&disabled_hours, 5_000, 10, 2, false),
        Ok(RebootAction::RebootNow)
    );

    let all_day_hours = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::AllDay,
        ..reboot
    };
    assert_eq!(
        evaluate_reboot_action(&all_day_hours, 5_000, 3, 2, false),
        Ok(RebootAction::WaitOutsideActiveHours)
    );

    let expedite = RebootDeadlinePolicy {
        expedite: true,
        ..reboot
    };
    assert_eq!(
        evaluate_reboot_action(&expedite, 5_000, 10, 0, true),
        Ok(RebootAction::RebootNow)
    );
    Ok(())
}

#[test]
fn wave_and_ring_progression_verifies_digests_and_counts_fail_closed() -> Result<(), PatchError> {
    let mut camp = build_multi_wave_campaign()?;
    assert_eq!(camp.state(), CampaignState::Draft);
    assert_eq!(camp.epoch(), 1);
    assert_eq!(camp.revision(), 1);
    assert_eq!(camp.campaign_id(), "camp-2026-12");
    assert_eq!(camp.catalog_snapshot_id(), "snap-1");
    assert!(camp.strict_stop());
    assert_eq!(camp.paused_at_secs(), None);
    assert_eq!(camp.pause_challenge_nonce(), None);
    assert!(!camp.can_issue_or_renew_lease(1));

    camp.activate()?;
    assert!(camp.can_issue_or_renew_lease(1));

    let healthy_at = |ts: i64| {
        [HealthSignalObservation {
            signal_id: "agent-health",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: ts,
        }]
    };
    let counts_ok = CohortCounts {
        verified_succeeded: 2,
        ..CohortCounts::default()
    };
    let [cohort_a, cohort_b] = camp.rings()[0].waves() else {
        return Err(PatchError::EmptyCampaignStructure);
    };
    let [broad_cohort] = camp.rings()[1].waves() else {
        return Err(PatchError::EmptyCampaignStructure);
    };
    let cohort_a_digest = cohort_a.cohort_digest();
    let cohort_b_digest = cohort_b.cohort_digest();
    let broad_digest = broad_cohort.cohort_digest();
    let healthy_1000 = healthy_at(1_000);

    // Content digest mismatch fails closed.
    let bad_content = GateObservation {
        counts: counts_ok,
        health_signals: &healthy_1000,
        cohort_digest: cohort_a_digest,
        content_digest: Sha256Digest::from_bytes([0xff; 32]),
        now_secs: 1_000,
    };
    assert_eq!(
        camp.evaluate_active_ring_gate(&bad_content, NONCE_A),
        Err(PatchError::CampaignContentDigestMismatch)
    );

    // Cohort digest mismatch fails closed.
    let bad_cohort = GateObservation {
        counts: counts_ok,
        health_signals: &healthy_1000,
        cohort_digest: cohort_b_digest,
        content_digest: camp.content_digest(),
        now_secs: 1_000,
    };
    assert_eq!(
        camp.evaluate_active_ring_gate(&bad_cohort, NONCE_A),
        Err(PatchError::CohortDigestMismatch)
    );

    // Denominator count mismatch fails closed.
    let bad_count = GateObservation {
        counts: CohortCounts {
            verified_succeeded: 3,
            ..counts_ok
        },
        health_signals: &healthy_1000,
        cohort_digest: cohort_a_digest,
        content_digest: camp.content_digest(),
        now_secs: 1_000,
    };
    assert_eq!(
        camp.evaluate_active_ring_gate(&bad_count, NONCE_A),
        Err(PatchError::CohortCountMismatch {
            expected: 2,
            observed: 3,
        })
    );

    // Initial canary batch soaks and promotes -> advances to subsequent batch inside canary ring.
    let obs_a_start = GateObservation {
        counts: counts_ok,
        health_signals: &healthy_1000,
        cohort_digest: cohort_a_digest,
        content_digest: camp.content_digest(),
        now_secs: 1_000,
    };
    let e1 = camp.evaluate_active_ring_gate(&obs_a_start, NONCE_A)?;
    assert!(matches!(e1.decision, GateDecision::Soaking { .. }));
    assert_eq!(camp.rings()[0].state(), RingState::Soaking);

    let healthy_1300 = healthy_at(1_300);
    let obs_a_done = GateObservation {
        health_signals: &healthy_1300,
        now_secs: 1_300,
        ..obs_a_start
    };
    let e2 = camp.evaluate_active_ring_gate(&obs_a_done, NONCE_A)?;
    assert!(matches!(e2.decision, GateDecision::Promote { .. }));
    assert_eq!(camp.active_ring_index(), 0);
    assert_eq!(camp.rings()[0].active_wave_index(), 1);
    assert_eq!(camp.rings()[0].state(), RingState::Active);
    assert!(camp.rings()[0].soak_clock().is_none());

    // Subsequent canary batch soaks and promotes -> advances to broad ring.
    let healthy_2000 = healthy_at(2_000);
    let obs_b_start = GateObservation {
        counts: counts_ok,
        health_signals: &healthy_2000,
        cohort_digest: cohort_b_digest,
        content_digest: camp.content_digest(),
        now_secs: 2_000,
    };
    assert!(matches!(
        camp.evaluate_active_ring_gate(&obs_b_start, NONCE_A)?
            .decision,
        GateDecision::Soaking { .. }
    ));
    let healthy_2300 = healthy_at(2_300);
    let obs_b_done = GateObservation {
        health_signals: &healthy_2300,
        now_secs: 2_300,
        ..obs_b_start
    };
    assert!(matches!(
        camp.evaluate_active_ring_gate(&obs_b_done, NONCE_A)?
            .decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(camp.rings()[0].state(), RingState::Promoted);
    assert_eq!(camp.active_ring_index(), 1);
    assert_eq!(camp.rings()[1].active_wave_index(), 0);
    assert_eq!(camp.rings()[1].state(), RingState::Active);

    // Pause advances epoch, pins pause timestamp & challenge nonce, and verifies receipts.
    // Because prior non-halting gate evaluations did not consume NONCE_A, it remains usable.
    let new_epoch = camp.pause(4_950, String::from(NONCE_A))?;
    assert_eq!(new_epoch, 2);
    assert_eq!(camp.paused_at_secs(), Some(4_950));
    assert_eq!(camp.pause_challenge_nonce(), Some(NONCE_A));
    assert!(!camp.can_issue_or_renew_lease(1));
    assert!(!camp.can_issue_or_renew_lease(2));

    let ep5_signer = principal("agent-ep-5")?;
    let other_ep_signer = principal("agent-ep-99")?;

    let stale_receipt = verify_pause_receipt(PauseReceipt {
        tenant_id: tenant(),
        campaign_id: String::from("camp-2026-12"),
        campaign_revision: 1,
        content_digest: camp.content_digest(),
        endpoint_id: String::from("ep-5"),
        signer_id: ep5_signer.clone(),
        campaign_epoch: 1,
        issued_at_secs: 4_960,
        nonce: String::from(NONCE_A),
    })?;
    assert_eq!(
        stale_receipt.policy_decision().profile,
        munio_crypto::registry::CryptoProfile::HybridDefenseInDepth
    );
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-5",
            expected_endpoint_signer: &ep5_signer,
            receipt: Some(&stale_receipt),
            lease_expires_at_secs: 5_000,
            clock_uncertainty_secs: 30,
            now_secs: 5_029,
        })?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-5",
            expected_endpoint_signer: &ep5_signer,
            receipt: Some(&stale_receipt),
            lease_expires_at_secs: 5_000,
            clock_uncertainty_secs: 30,
            now_secs: 5_030,
        })?,
        EffectivePauseStatus::ConfirmedByLeaseExpiry
    );

    // Future epoch receipt (epoch + 1) must NOT confirm pause for current epoch.
    let future_epoch_receipt = verify_pause_receipt(PauseReceipt {
        tenant_id: tenant(),
        campaign_id: String::from("camp-2026-12"),
        campaign_revision: 1,
        content_digest: camp.content_digest(),
        endpoint_id: String::from("ep-5"),
        signer_id: ep5_signer.clone(),
        campaign_epoch: 3,
        issued_at_secs: 5_000,
        nonce: String::from(NONCE_A),
    })?;
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-5",
            expected_endpoint_signer: &ep5_signer,
            receipt: Some(&future_epoch_receipt),
            lease_expires_at_secs: 9_000,
            clock_uncertainty_secs: 30,
            now_secs: 5_000,
        })?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );

    // Wrong revision, wrong content digest, wrong nonce, pre-pause issuance, or wrong signer
    // must NOT confirm pause.
    for bad_receipt in [
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-2026-12"),
            campaign_revision: 2,
            content_digest: camp.content_digest(),
            endpoint_id: String::from("ep-5"),
            signer_id: ep5_signer.clone(),
            campaign_epoch: 2,
            issued_at_secs: 5_000,
            nonce: String::from(NONCE_A),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-2026-12"),
            campaign_revision: 1,
            content_digest: Sha256Digest::from_bytes([0xee; 32]),
            endpoint_id: String::from("ep-5"),
            signer_id: ep5_signer.clone(),
            campaign_epoch: 2,
            issued_at_secs: 5_000,
            nonce: String::from(NONCE_A),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-2026-12"),
            campaign_revision: 1,
            content_digest: camp.content_digest(),
            endpoint_id: String::from("ep-5"),
            signer_id: ep5_signer.clone(),
            campaign_epoch: 2,
            issued_at_secs: 5_000,
            nonce: String::from(NONCE_WRONG),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-2026-12"),
            campaign_revision: 1,
            content_digest: camp.content_digest(),
            endpoint_id: String::from("ep-5"),
            signer_id: ep5_signer.clone(),
            campaign_epoch: 2,
            issued_at_secs: 4_949,
            nonce: String::from(NONCE_A),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-2026-12"),
            campaign_revision: 1,
            content_digest: camp.content_digest(),
            endpoint_id: String::from("ep-5"),
            signer_id: other_ep_signer,
            campaign_epoch: 2,
            issued_at_secs: 5_000,
            nonce: String::from(NONCE_A),
        },
    ] {
        let verified_bad = verify_pause_receipt(bad_receipt)?;
        assert_eq!(
            camp.effective_pause_status(&PauseConfirmationInput {
                endpoint_id: "ep-5",
                expected_endpoint_signer: &ep5_signer,
                receipt: Some(&verified_bad),
                lease_expires_at_secs: 9_000,
                clock_uncertainty_secs: 30,
                now_secs: 5_000,
            })?,
            EffectivePauseStatus::PendingDisconnectConfirmation
        );
    }

    // Exact revision + content_digest + epoch + nonce + signer + paused_at <= issued_at <= now confirms.
    let valid_receipt = verify_pause_receipt(PauseReceipt {
        tenant_id: tenant(),
        campaign_id: String::from("camp-2026-12"),
        campaign_revision: 1,
        content_digest: camp.content_digest(),
        endpoint_id: String::from("ep-5"),
        signer_id: ep5_signer.clone(),
        campaign_epoch: 2,
        issued_at_secs: 5_000,
        nonce: String::from(NONCE_A),
    })?;
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-5",
            expected_endpoint_signer: &ep5_signer,
            receipt: Some(&valid_receipt),
            lease_expires_at_secs: 9_000,
            clock_uncertainty_secs: 30,
            now_secs: 5_000,
        })?,
        EffectivePauseStatus::ConfirmedByReceipt
    );
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-5",
            expected_endpoint_signer: &ep5_signer,
            receipt: Some(&valid_receipt),
            lease_expires_at_secs: 9_000,
            clock_uncertainty_secs: 30,
            now_secs: 4_999,
        })?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );

    // Resume clears pause metadata; reusing already-consumed NONCE_A fails closed.
    camp.activate()?;
    assert_eq!(camp.paused_at_secs(), None);
    assert_eq!(camp.pause_challenge_nonce(), None);
    assert_eq!(
        camp.pause(5_100, String::from(NONCE_A)),
        Err(PatchError::ChallengeNonceReused)
    );
    let healthy_6000 = healthy_at(6_000);
    let obs_broad_start = GateObservation {
        counts: counts_ok,
        health_signals: &healthy_6000,
        cohort_digest: broad_digest,
        content_digest: camp.content_digest(),
        now_secs: 6_000,
    };
    assert_eq!(
        camp.evaluate_active_ring_gate(&obs_broad_start, NONCE_A),
        Err(PatchError::ChallengeNonceReused)
    );
    camp.evaluate_active_ring_gate(&obs_broad_start, NONCE_B)?;
    let healthy_6300 = healthy_at(6_300);
    let obs_broad_done = GateObservation {
        health_signals: &healthy_6300,
        now_secs: 6_300,
        ..obs_broad_start
    };
    camp.evaluate_active_ring_gate(&obs_broad_done, NONCE_B)?;
    assert_eq!(camp.state(), CampaignState::Completed);

    // Halted gate on a fresh campaign advances epoch and pins caller-supplied halt nonce.
    let mut camp_halt = build_multi_wave_campaign()?;
    camp_halt.activate()?;
    let unhealthy = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Fail),
        observed_at_secs: 1_000,
    }];
    let halt_obs = GateObservation {
        counts: counts_ok,
        health_signals: &unhealthy,
        cohort_digest: cohort_a_digest,
        content_digest: camp_halt.content_digest(),
        now_secs: 1_000,
    };
    let halt_eval = camp_halt.evaluate_active_ring_gate(&halt_obs, NONCE_C)?;
    assert_eq!(
        halt_eval.decision,
        GateDecision::Halted {
            reason: GateHaltReason::HealthPredicateFailed,
        }
    );
    assert_eq!(camp_halt.state(), CampaignState::Halted);
    assert_eq!(camp_halt.epoch(), 2);
    assert_eq!(camp_halt.paused_at_secs(), Some(1_000));
    assert_eq!(camp_halt.pause_challenge_nonce(), Some(NONCE_C));
    Ok(())
}

#[test]
fn endpoint_admission_enforces_cohort_windows_recovery_span_and_safety() -> Result<(), PatchError> {
    let site_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("site:hospital-a"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
        interval: WindowInterval {
            start_utc: 1_000,
            end_utc: 2_000,
        },
    };
    let unrelated_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("site:unrelated-clinic"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x12; 32]),
        interval: WindowInterval {
            start_utc: 3_000,
            end_utc: 4_000,
        },
    };
    let registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![site_window.clone(), unrelated_window.clone()],
        endpoint_scope_memberships: memberships(&[
            ("ep-1", &["site:hospital-a"]),
            ("ep-2", &["site:hospital-a"]),
        ]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let recovery = valid_recovery(Some(1_600))?;
    let mut camp = build_campaign_for_registry(&registry, recovery.clone())?;

    let scopes = BTreeSet::from([String::from("site:hospital-a")]);
    let env = ExecutionEnvironment::PersistentHost;
    let pw_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let pw_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let safety_ok = SafetyEvaluationInput {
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

    let base_req = EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_revision: camp.revision(),
        lease_content_digest: camp.content_digest(),
        lease_epoch: 1,
        endpoint_online: true,
        now_secs: 1_050,
        start_utc_secs: 1_100,
        max_duration_secs: 300,
        safe_stop_margin_secs: 100,
        window_registry: &registry,
        candidate_recovery_plan: &recovery,
        environment: &env,
        power_policy: &pw_policy,
        power_state: &pw_state,
        safety_input: &safety_ok,
    };

    // Valid request completes at 1_500 < recovery expiry 1_600 -> admitted!
    let admitted = camp.admit_endpoint_execution(&base_req)?;
    assert_eq!(admitted.window(), site_window.interval);

    // Permuted window order hashes identically and is admitted cleanly.
    let permuted_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![unrelated_window.clone(), site_window.clone()],
        endpoint_scope_memberships: registry.endpoint_scope_memberships.clone(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&registry)?,
        compute_window_registry_digest(&permuted_registry)?
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &permuted_registry,
            ..base_req.clone()
        })?
        .window(),
        site_window.interval
    );

    // Tampered registry contents under the same window_revision_id fail closed via digest pin.
    let mut tampered_registry = registry.clone();
    tampered_registry.windows[0].interval.end_utc = 9_999;
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &tampered_registry,
            ..base_req.clone()
        }),
        Err(PatchError::WindowRegistryDigestMismatch)
    );

    // Lease revision mismatch and content digest mismatch fail closed.
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            lease_revision: 2,
            ..base_req.clone()
        }),
        Err(PatchError::CampaignRevisionMismatch {
            expected_revision: 1,
            presented_revision: 2,
        })
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            lease_content_digest: Sha256Digest::from_bytes([0xee; 32]),
            ..base_req.clone()
        }),
        Err(PatchError::CampaignContentDigestMismatch)
    );

    // Tenant-wide ("*", "tenant:<id>") and device-specific ("ep-1", "device:ep-1") blackout
    // windows are automatically intersected even when omitted from endpoint_scopes.
    for auto_scope in [
        String::from("*"),
        format!("tenant:{}", tenant().as_str()),
        String::from("ep-1"),
        String::from("device:ep-1"),
    ] {
        let blackout_registry = MaintenanceWindowRegistry {
            tenant_id: tenant(),
            window_revision_id: String::from("win-rev-1"),
            windows: vec![
                site_window.clone(),
                ScopedWindow {
                    scope: WindowScopeKey {
                        tenant_id: tenant(),
                        target_scope: auto_scope,
                    },
                    gate_policy_digest: Sha256Digest::from_bytes([0x14; 32]),
                    interval: WindowInterval {
                        start_utc: 1_200,
                        end_utc: 1_550,
                    },
                },
            ],
            endpoint_scope_memberships: registry.endpoint_scope_memberships.clone(),
            pinned_timezone_digests: BTreeMap::new(),
        };
        let blackout_camp = build_campaign_for_registry(&blackout_registry, recovery.clone())?;
        assert_eq!(
            blackout_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
                window_registry: &blackout_registry,
                now_secs: 1_100,
                start_utc_secs: 1_100,
                max_duration_secs: 100,
                safe_stop_margin_secs: 0,
                ..base_req.clone()
            }),
            Err(PatchError::OutsideMaintenanceWindow)
        );
        assert_eq!(
            blackout_camp
                .admit_endpoint_execution(&EndpointAdmissionRequest {
                    window_registry: &blackout_registry,
                    now_secs: 1_250,
                    start_utc_secs: 1_250,
                    max_duration_secs: 200,
                    safe_stop_margin_secs: 50,
                    ..base_req.clone()
                })?
                .window(),
            WindowInterval {
                start_utc: 1_200,
                end_utc: 1_550,
            }
        );
    }

    // Multi-scope endpoint intersects ALL matching scopes from the complete registry, and
    // omitting a pinned restrictive group scope (e.g. group:icu-workstations) fails closed.
    let tighter_group_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("group:icu-workstations"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x13; 32]),
        interval: WindowInterval {
            start_utc: 1_200,
            end_utc: 1_550,
        },
    };
    let multi_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![
            site_window.clone(),
            tighter_group_window,
            unrelated_window.clone(),
        ],
        endpoint_scope_memberships: memberships(&[(
            "ep-1",
            &["site:hospital-a", "group:icu-workstations"],
        )]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let multi_camp = build_campaign_for_registry(&multi_registry, recovery.clone())?;
    let multi_scopes = BTreeSet::from([
        String::from("site:hospital-a"),
        String::from("group:icu-workstations"),
    ]);
    // Omitting group:icu-workstations from the request is refused fail-closed.
    assert_eq!(
        multi_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_scopes: &scopes,
            window_registry: &multi_registry,
            now_secs: 1_100,
            start_utc_secs: 1_100,
            max_duration_secs: 100,
            safe_stop_margin_secs: 0,
            ..base_req.clone()
        }),
        Err(PatchError::EndpointScopeMembershipMismatch)
    );
    assert_eq!(
        multi_camp
            .admit_endpoint_execution(&EndpointAdmissionRequest {
                endpoint_scopes: &multi_scopes,
                window_registry: &multi_registry,
                now_secs: 1_250,
                start_utc_secs: 1_250,
                max_duration_secs: 200,
                safe_stop_margin_secs: 50,
                ..base_req.clone()
            })?
            .window(),
        WindowInterval {
            start_utc: 1_200,
            end_utc: 1_550,
        }
    );
    // Inside site window [1000, 2000) but outside tighter group intersection [1200, 1550).
    assert_eq!(
        multi_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_scopes: &multi_scopes,
            window_registry: &multi_registry,
            now_secs: 1_100,
            start_utc_secs: 1_100,
            max_duration_secs: 100,
            safe_stop_margin_secs: 0,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );

    // Zero-duration boundary tests around [1_000, 1_500): start_utc - 1, start_utc,
    // end_utc - 1, end_utc, end_utc + 1.
    let zero_dur_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("site:hospital-a"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            interval: WindowInterval {
                start_utc: 1_000,
                end_utc: 1_500,
            },
        }],
        endpoint_scope_memberships: registry.endpoint_scope_memberships.clone(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let zero_dur_camp = build_campaign_for_registry(&zero_dur_registry, recovery.clone())?;
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 999,
            start_utc_secs: 999,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );
    assert_eq!(
        zero_dur_camp
            .admit_endpoint_execution(&EndpointAdmissionRequest {
                now_secs: 1_000,
                start_utc_secs: 1_000,
                max_duration_secs: 0,
                safe_stop_margin_secs: 0,
                window_registry: &zero_dur_registry,
                ..base_req.clone()
            })?
            .window(),
        WindowInterval {
            start_utc: 1_000,
            end_utc: 1_500,
        }
    );
    assert_eq!(
        zero_dur_camp
            .admit_endpoint_execution(&EndpointAdmissionRequest {
                now_secs: 1_499,
                start_utc_secs: 1_499,
                max_duration_secs: 0,
                safe_stop_margin_secs: 0,
                window_registry: &zero_dur_registry,
                ..base_req.clone()
            })?
            .window(),
        WindowInterval {
            start_utc: 1_000,
            end_utc: 1_500,
        }
    );
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_500,
            start_utc_secs: 1_500,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_501,
            start_utc_secs: 1_501,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );

    // Backdated start_utc_secs beyond MAX_ADMISSION_START_BACKDATE_SKEW_SECS fails closed,
    // and within-skew backdating cannot reopen a closed window or expired recovery plan.
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_401,
            start_utc_secs: 1_100,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::BackdatedAdmissionStart {
            start_utc_secs: 1_100,
            min_allowed_start_utc_secs: 1_101,
        })
    );
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_500,
            start_utc_secs: 1_250,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );
    assert_eq!(
        zero_dur_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_450,
            start_utc_secs: 1_200,
            max_duration_secs: 60,
            safe_stop_margin_secs: 0,
            window_registry: &zero_dur_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_650,
            start_utc_secs: 1_400,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            ..base_req.clone()
        }),
        Err(PatchError::RecoveryReclassificationRequiresNewPlan)
    );

    // Passive safety classification is refused fail-closed even when all predicates are Safe.
    let passive_safety = SafetyEvaluationInput {
        intrusion: ActionIntrusion::PassiveObserve,
        ..safety_ok
    };
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            safety_input: &passive_safety,
            ..base_req.clone()
        }),
        Err(PatchError::NonIntrusiveSafetyClassificationRefused)
    );

    // Endpoint outside active wave's pinned cohort fails closed.
    let wrong_ep = EndpointAdmissionRequest {
        endpoint_id: "ep-3",
        ..base_req.clone()
    };
    assert_eq!(
        camp.admit_endpoint_execution(&wrong_ep),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-3"),
        })
    );

    // Recovery reversal window expiring BEFORE completion_utc_secs fails closed!
    let late_span = EndpointAdmissionRequest {
        now_secs: 1_300,
        start_utc_secs: 1_300,
        max_duration_secs: 250,
        safe_stop_margin_secs: 100,
        ..base_req.clone()
    };
    assert_eq!(
        camp.admit_endpoint_execution(&late_span),
        Err(PatchError::RecoveryReclassificationRequiresNewPlan)
    );

    // Compensation and Restore plans with UninstallWindowed also fail closed when window
    // expires between start and worst-case completion.
    for class in [RecoveryClass::Compensation, RecoveryClass::Restore] {
        let windowed_recovery = RecoveryPlan {
            class,
            mechanism: MechanismGuarantee::UninstallWindowed,
            support_profile_id: String::from("windows-11-x64"),
            reversal_fixture: None,
            uninstall_window_expires_at_secs: Some(1_450),
            max_fixture_age_secs: None,
            operator_instructions: String::from("Uninstall within bounded OS rollback window."),
        };
        let windowed_camp = build_campaign_for_registry(&registry, windowed_recovery.clone())?;
        assert_eq!(
            windowed_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
                candidate_recovery_plan: &windowed_recovery,
                now_secs: 1_100,
                start_utc_secs: 1_100,
                max_duration_secs: 300,
                safe_stop_margin_secs: 50,
                ..base_req.clone()
            }),
            Err(PatchError::RecoveryReclassificationRequiresNewPlan)
        );
        assert_eq!(
            windowed_camp
                .admit_endpoint_execution(&EndpointAdmissionRequest {
                    candidate_recovery_plan: &windowed_recovery,
                    now_secs: 1_100,
                    start_utc_secs: 1_100,
                    max_duration_secs: 200,
                    safe_stop_margin_secs: 50,
                    ..base_req.clone()
                })?
                .window(),
            site_window.interval
        );
    }

    // Negative duration fails closed.
    let neg_dur = EndpointAdmissionRequest {
        max_duration_secs: -1,
        ..base_req.clone()
    };
    assert_eq!(
        camp.admit_endpoint_execution(&neg_dur),
        Err(PatchError::Window(WindowError::NegativeDuration))
    );

    // Empty or blank endpoint_scopes fail closed.
    let empty_scopes = BTreeSet::new();
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_scopes: &empty_scopes,
            ..base_req.clone()
        }),
        Err(PatchError::InvalidField {
            field: "endpoint_scopes",
        })
    );
    let blank_scopes = BTreeSet::from([String::from(" ")]);
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_scopes: &blank_scopes,
            ..base_req.clone()
        }),
        Err(PatchError::InvalidField {
            field: "endpoint_scopes",
        })
    );

    // Registry tenant mismatch, entry tenant mismatch, revision mismatch, blank entry scope,
    // and no matching scope each fail closed.
    let mut foreign_registry = registry.clone();
    foreign_registry.tenant_id = TenantId::from_bytes([0x99; 16]);
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &foreign_registry,
            ..base_req.clone()
        }),
        Err(PatchError::TenantMismatch)
    );

    let mut foreign_entry_registry = registry.clone();
    foreign_entry_registry.windows[1].scope.tenant_id = TenantId::from_bytes([0x99; 16]);
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &foreign_entry_registry,
            ..base_req.clone()
        }),
        Err(PatchError::TenantMismatch)
    );

    let mut wrong_rev_registry = registry.clone();
    wrong_rev_registry.window_revision_id = String::from("win-rev-old");
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &wrong_rev_registry,
            ..base_req.clone()
        }),
        Err(PatchError::WindowRevisionMismatch)
    );

    let mut blank_scope_registry = registry.clone();
    blank_scope_registry.windows[1].scope.target_scope = String::from("  ");
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            window_registry: &blank_scope_registry,
            ..base_req.clone()
        }),
        Err(PatchError::WindowScopeMismatch)
    );

    let unmatched_scopes = BTreeSet::from([String::from("site:unmatched")]);
    let unmatched_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![site_window, unrelated_window],
        endpoint_scope_memberships: memberships(&[("ep-1", &["site:unmatched"])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let unmatched_camp = build_campaign_for_registry(&unmatched_registry, recovery.clone())?;
    assert_eq!(
        unmatched_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_scopes: &unmatched_scopes,
            window_registry: &unmatched_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );

    // Strict-stop offline start, stale epoch, outside window, and clinical safety block fail closed.
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_online: false,
            ..base_req.clone()
        }),
        Err(PatchError::StrictStopOfflineStartRefused)
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            lease_epoch: 99,
            ..base_req.clone()
        }),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 1,
            presented_epoch: 99,
        })
    );
    let short_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("site:hospital-a"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            interval: WindowInterval {
                start_utc: 1_000,
                end_utc: 1_375,
            },
        }],
        endpoint_scope_memberships: registry.endpoint_scope_memberships.clone(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let short_camp = build_campaign_for_registry(&short_registry, recovery.clone())?;
    assert_eq!(
        short_camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            now_secs: 1_350,
            start_utc_secs: 1_350,
            max_duration_secs: 50,
            safe_stop_margin_secs: 0,
            window_registry: &short_registry,
            ..base_req.clone()
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );

    let clinical_unknown = SafetyEvaluationInput {
        criticality: DeviceCriticality::ClinicalSupport,
        patient_in_care: SafetyValue::Unknown,
        ..safety_ok
    };
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            safety_input: &clinical_unknown,
            ..base_req.clone()
        }),
        Err(PatchError::DeviceSafetyDenied {
            decision: SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            },
        })
    );

    // Active ring in Halted/Paused state refuses lease issuance and admission even if
    // campaign.state were Active.
    camp.set_ring_state_for_test(0, RingState::Halted);
    assert!(!camp.can_issue_or_renew_lease(1));
    assert!(matches!(
        camp.admit_endpoint_execution(&base_req),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    Ok(())
}

struct RoundTripEvidenceVerifier {
    expected_signer: String,
    expected_algorithm: String,
    expected_payload: Vec<u8>,
    expected_artifact: Vec<u8>,
    expect_inline: bool,
}

impl EvidenceSignatureVerifier for RoundTripEvidenceVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        if context != SignatureContext::OuterRecord
            || signature.signer != self.expected_signer
            || signature.algorithm != self.expected_algorithm
            || signing_payload != self.expected_payload.as_slice()
        {
            return Err(EvidenceError::SignatureVerificationFailed { context });
        }
        let expected_digest = try_sha256(&self.expected_artifact)
            .map_err(|_| EvidenceError::SignatureVerificationFailed { context })?;
        if signature.digest != format!("sha256:{}", expected_digest.to_hex()) {
            return Err(EvidenceError::SignatureVerificationFailed { context });
        }
        match (self.expect_inline, signature.value.as_deref()) {
            (true, Some(b64)) => {
                let decoded = decode_standard(b64)
                    .map_err(|_| EvidenceError::SignatureVerificationFailed { context })?;
                if decoded != self.expected_artifact {
                    return Err(EvidenceError::SignatureVerificationFailed { context });
                }
                Ok(())
            }
            (false, None) => Ok(()),
            _ => Err(EvidenceError::SignatureVerificationFailed { context }),
        }
    }
}

#[test]
fn execution_ledger_epoch_guards_and_verified_evidence_projection() -> Result<(), PatchError> {
    assert_eq!(
        EndpointExecutionLedger::with_capacity_limit(0).err(),
        Some(PatchError::InvalidField {
            field: "max_entries"
        })
    );
    assert_eq!(
        EndpointExecutionLedger::with_capacity_limits(10, 0).err(),
        Some(PatchError::InvalidField {
            field: "max_entries_per_tenant"
        })
    );
    assert_eq!(
        EndpointExecutionLedger::with_capacity_limits(10, 11).err(),
        Some(PatchError::InvalidField {
            field: "max_entries_per_tenant"
        })
    );
    let mut ledger = EndpointExecutionLedger::new();
    assert!(ledger.is_empty());
    assert_eq!(ledger.len(), 0);
    assert_eq!(
        ledger.capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES
    );
    assert_eq!(
        ledger.per_tenant_capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT
    );

    let digest_v1 = default_content_digest();
    let digest_v2 = Sha256Digest::from_bytes([0x66; 32]);
    let mut camp_v1 = build_active_campaign_with_params(
        "camp-1",
        1,
        tenant(),
        digest_v1,
        &["ep-1", "ep-2", "ep-3"],
    )?;
    let camp_v2 =
        build_active_campaign_with_params("camp-1", 2, tenant(), digest_v2, &["ep-1", "ep-4"])?;

    // Zero presented epoch or mismatched epoch rejected fail-closed.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            0,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 1,
            presented_epoch: 0,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            2,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 1,
            presented_epoch: 2,
        })
    );
    // New record cannot skip Queued.
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger.tenant_entry_count(&tenant()), 1);
    assert!(!ledger.is_empty());

    // Different idempotency_key for the SAME endpoint while active is rejected fail-closed.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-duplicate-key",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConcurrentEndpointExecution {
            endpoint_id: String::from("ep-1"),
        })
    );

    // Same campaign_id/endpoint under revision 2 while revision 1 is active is blocked by
    // cross-revision active exclusion, while a different endpoint (`ep-4`) on revision 2 is
    // accepted independently.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v2,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConcurrentEndpointExecution {
            endpoint_id: String::from("ep-1"),
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v2,
            "ep-4",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(ledger.len(), 2);

    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::Deduplicated
    );
    // Same-state replay with drifted epoch fails closed with ExecutionEpochRebind.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            2,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ExecutionEpochRebind {
            stored_epoch: 1,
            requested_epoch: 2,
        })
    );

    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Dispatched,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Applying,
        )?,
        DeliveryOutcome::Transitioned
    );

    // Pausing the campaign blocks forward dispatch transitions on paused/stale epochs, while
    // preserving post-dispatch outcome and recovery reporting for already-started records.
    let paused_epoch = camp_v1.pause_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;
    assert_eq!(paused_epoch, 2);
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-3",
            "idem-3",
            paused_epoch,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Applying,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    // Outcome transitions remain allowed after pause within [existing.epoch, campaign.epoch].
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::RebootPending,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            paused_epoch,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    // Post-completion replay with same epoch deduplicates even while paused; future epoch fails.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            paused_epoch,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-1",
            paused_epoch,
            EndpointExecutionState::Applying,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // Resume campaign: already-succeeded endpoint cannot be re-queued under a new idempotency key.
    camp_v1.activate_in_ledger(&mut ledger)?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-1",
            "idem-retry-after-success",
            paused_epoch,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::EndpointExecutionAlreadyCompleted {
            endpoint_id: String::from("ep-1"),
        })
    );

    // Per-tenant quota isolates tenants and terminal eviction reclaims capacity while
    // preserving durable completion deduplication.
    let other_tenant = TenantId::from_bytes([0x99; 16]);
    let camp_t1 = build_active_campaign_with_params(
        "camp-cap",
        1,
        tenant(),
        digest_v1,
        &["ep-1", "ep-2", "ep-3"],
    )?;
    let camp_t2 = build_active_campaign_with_params(
        "camp-cap",
        1,
        other_tenant.clone(),
        digest_v1,
        &["ep-1", "ep-2"],
    )?;
    let mut bounded = EndpointExecutionLedger::with_capacity_limits(2, 1)?;
    assert_eq!(bounded.capacity_limit(), 2);
    assert_eq!(bounded.per_tenant_capacity_limit(), 1);
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    // Same tenant hits per-tenant quota at 1 while second tenant can still insert up to global 2.
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-2",
            "idem-2",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t2,
            "ep-1",
            "idem-t2-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    // Third tenant would hit global capacity 2 (here verify with a 2-per-tenant, 2-global ledger).
    let mut global_capped = EndpointExecutionLedger::with_capacity_limits(1, 1)?;
    assert_eq!(
        test_record_delivery(
            &mut global_capped,
            &camp_t1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(
        test_record_delivery(
            &mut global_capped,
            &camp_t2,
            "ep-1",
            "idem-t2-1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    // Complete ep-1 for tenant 1, compact terminal records for tenant 1, verify tombstones
    // remain counted against quota (no unbounded auxiliary set) AND ep-1 remains blocked.
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Dispatched,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Applying,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(bounded.compact_terminal_records_for_tenant(&tenant()), 1);
    assert_eq!(bounded.tombstone_count(), 1);
    assert_eq!(bounded.tenant_entry_count(&tenant()), 1);
    assert_eq!(bounded.tenant_entry_count(&other_tenant), 1);
    assert_eq!(bounded.len(), 2);
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1,
            "ep-1",
            "idem-1-replay-after-compact",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::EndpointExecutionAlreadyCompleted {
            endpoint_id: String::from("ep-1"),
        })
    );
    // Active campaign cannot be pruned yet; halting it allows safe retirement pruning that
    // reclaims tenant 1's quota and durable completion lock while preserving tenant 2.
    assert!(matches!(
        bounded.prune_retired_campaign(&camp_t1),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    let mut camp_t1_halted = camp_t1;
    camp_t1_halted.halt_in_ledger(
        &mut bounded,
        2_000,
        String::from("a1b2c3d4e5f60718293a4b5c6d7e8f90"),
    )?;
    assert_eq!(bounded.prune_retired_campaign(&camp_t1_halted)?, 1);
    assert_eq!(bounded.tombstone_count(), 0);
    assert_eq!(bounded.tenant_entry_count(&tenant()), 0);
    assert_eq!(bounded.tenant_entry_count(&other_tenant), 1);
    assert_eq!(bounded.len(), 1);
    let camp_t1_next =
        build_active_campaign_with_params("camp-t1-next", 1, tenant(), digest_v1, &["ep-2"])?;
    assert_eq!(
        test_record_delivery(
            &mut bounded,
            &camp_t1_next,
            "ep-2",
            "idem-2",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // Failed -> RecoveredAfterFailure emits fail status in Evidence 0.2 and frees concurrency lock.
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-2",
        "idem-2",
        paused_epoch,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-2",
        "idem-2",
        paused_epoch,
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-2",
        "idem-2",
        paused_epoch,
        EndpointExecutionState::RecoveredAfterFailure,
    )?;
    // After terminal failure, a fresh attempt with a new idempotency key is allowed.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1,
            "ep-2",
            "idem-2-retry",
            paused_epoch,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let t = tenant();
    let ev_signer = principal("patch-server-01")?;
    let ev_keys = signer_keys("evidence", 0x91);
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &ev_signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &ev_keys,
    }];
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let policy_digest = Sha256Digest::from_bytes([0xcd; 32]);

    let rec_pass = ledger
        .get(&tenant(), "camp-1", 1, digest_v1, "ep-1", "idem-1")
        .ok_or(PatchError::InvalidField { field: "record" })?;

    // Blank framework_version fails closed.
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            rec_pass,
            suite,
            &ComplianceEvidenceMetadata {
                record_id: "ev-patch-001",
                signer_id: &ev_signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "  ",
                control_id: "7.3",
            },
        ),
        Err(PatchError::InvalidField {
            field: "evidence_metadata",
        })
    );

    let pass_payload = build_patch_compliance_evidence_signing_payload(
        rec_pass,
        suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-patch-001",
            signer_id: &ev_signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
    )?;
    let pass_env = sign_envelope(SignatureDomain::Evidence, pass_payload.clone(), &ev_keys)?;
    // Wrong signer purpose fails closed.
    let wrong_purpose_auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &ev_signer,
        purpose: SignerPurpose::CatalogSnapshot,
        trusted_keys: &ev_keys,
    }];
    assert_eq!(
        emit_patch_compliance_evidence(
            rec_pass,
            &ComplianceEvidenceMetadata {
                record_id: "ev-patch-001",
                signer_id: &ev_signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
            &pass_env,
            &wrong_purpose_auth,
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );
    let (ev_pass, ocsf_pass, ev_pass_decision) = emit_patch_compliance_evidence(
        rec_pass,
        &ComplianceEvidenceMetadata {
            record_id: "ev-patch-001",
            signer_id: &ev_signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
        &pass_env,
        &authorized,
        &crypto,
    )?
    .into_parts();
    assert_eq!(ev_pass_decision.warning(), None);
    assert_eq!(
        ev_pass_decision.profile,
        CryptoProfile::HybridDefenseInDepth
    );
    assert_eq!(ev_pass.record_id(), "ev-patch-001");
    assert_eq!(ocsf_pass.manifest.class_uid, Some(2003));
    assert!(ocsf_pass.event.is_some());

    // End-to-end cryptographic round-trip through verify_evidence_authenticated (inline value).
    let inline_artifact = encode_cosignature_artifact(&pass_env)?;
    let canonical_ev = ev_pass.record().to_canonical_string()?;
    let rt_verifier = RoundTripEvidenceVerifier {
        expected_signer: ev_signer.as_str().to_owned(),
        expected_algorithm: suite.as_str().to_owned(),
        expected_payload: pass_payload.clone(),
        expected_artifact: inline_artifact,
        expect_inline: true,
    };
    let auth_ev = verify_evidence_authenticated(canonical_ev.as_bytes(), &rt_verifier)?;
    assert_eq!(
        auth_ev.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    assert!(auth_ev.outer_signature().value.is_some());

    // Oversized composite signature artifact (> MAX_SIGNATURE_VALUE_BYTES) omits inline value
    // and still authenticates cleanly via detached digest lookup.
    struct AcceptLargeSignatureVerifier;
    impl munio_crypto::roles::SignatureVerifier for AcceptLargeSignatureVerifier {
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
    let large_verifier = AcceptLargeSignatureVerifier;
    let large_crypto = PatchCryptoContext {
        verifier: &large_verifier,
        ..test_crypto_context(&verifier)
    };
    let mut large_env = pass_env.clone();
    if let Some(first) = large_env.components.first_mut() {
        first.signature = vec![0xab; MAX_SIGNATURE_VALUE_BYTES];
    }
    let ev_detached_out = emit_patch_compliance_evidence(
        rec_pass,
        &ComplianceEvidenceMetadata {
            record_id: "ev-patch-001",
            signer_id: &ev_signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
        &large_env,
        &authorized,
        &large_crypto,
    )?;
    let ev_detached = ev_detached_out.evidence();
    let detached_artifact = encode_cosignature_artifact(&large_env)?;
    let detached_canonical = ev_detached.record().to_canonical_string()?;
    let detached_rt = RoundTripEvidenceVerifier {
        expected_signer: ev_signer.as_str().to_owned(),
        expected_algorithm: suite.as_str().to_owned(),
        expected_payload: pass_payload,
        expected_artifact: detached_artifact,
        expect_inline: false,
    };
    let auth_detached = verify_evidence_authenticated(detached_canonical.as_bytes(), &detached_rt)?;
    assert!(auth_detached.outer_signature().value.is_none());

    // Cross-tenant authorized signer entry is rejected fail-closed.
    let foreign_auth = [AuthorizedSigner {
        tenant_id: &other_tenant,
        principal_id: &ev_signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &ev_keys,
    }];
    assert_eq!(
        emit_patch_compliance_evidence(
            rec_pass,
            &ComplianceEvidenceMetadata {
                record_id: "ev-patch-001",
                signer_id: &ev_signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
            &pass_env,
            &foreign_auth,
            &crypto,
        ),
        Err(PatchError::UnauthorizedSigner)
    );

    // Corrupted evidence signature fails closed.
    let mut bad_env = pass_env;
    if let Some(c) = bad_env.components.first_mut() {
        c.signature[0] ^= 0xff;
    }
    assert!(matches!(
        emit_patch_compliance_evidence(
            rec_pass,
            &ComplianceEvidenceMetadata {
                record_id: "ev-patch-001",
                signer_id: &ev_signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
            &bad_env,
            &authorized,
            &crypto,
        ),
        Err(PatchError::CryptoPolicy(_))
    ));

    let rec_fail = ledger
        .get(&tenant(), "camp-1", 1, digest_v1, "ep-2", "idem-2")
        .ok_or(PatchError::InvalidField { field: "record" })?;
    let fail_payload = build_patch_compliance_evidence_signing_payload(
        rec_fail,
        suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-patch-002",
            signer_id: &ev_signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:01:00Z",
            framework: "NIS2",
            framework_version: "2022/2555",
            control_id: "21.2.e",
        },
    )?;
    let fail_env = sign_envelope(SignatureDomain::Evidence, fail_payload, &ev_keys)?;
    let (_ev_fail, ocsf_fail, _fail_decision) = emit_patch_compliance_evidence(
        rec_fail,
        &ComplianceEvidenceMetadata {
            record_id: "ev-patch-002",
            signer_id: &ev_signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:01:00Z",
            framework: "NIS2",
            framework_version: "2022/2555",
            control_id: "21.2.e",
        },
        &fail_env,
        &authorized,
        &crypto,
    )?
    .into_parts();
    assert_eq!(ocsf_fail.manifest.class_uid, Some(2003));
    assert!(ocsf_fail.event.is_some());
    Ok(())
}

#[test]
fn campaign_validation_and_pause_halt_error_branches_fail_closed() -> Result<(), PatchError> {
    let valid_tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let valid_cohort = cohort_with_digest(&["ep-1"])?;
    let valid_spec = [RingBuildSpec {
        template: valid_tpl.clone(),
        wave_cohorts: vec![valid_cohort.clone()],
    }];

    // Empty cohort or blank endpoint fails compute_cohort_digest.
    assert_eq!(
        compute_cohort_digest(&BTreeSet::new()),
        Err(PatchError::InvalidField {
            field: "pinned_cohort"
        })
    );
    assert_eq!(
        compute_cohort_digest(&BTreeSet::from([String::from(" ")])),
        Err(PatchError::InvalidField {
            field: "pinned_cohort"
        })
    );

    // Revision 0 fails closed.
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-1"),
            revision: 0,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (valid_spec).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::InvalidField { field: "revision" })
    );

    // Duplicate endpoint across waves or rings fails closed.
    let dup_across_waves = [RingBuildSpec {
        template: valid_tpl.clone(),
        wave_cohorts: vec![
            cohort_with_digest(&["ep-1", "ep-2"])?,
            cohort_with_digest(&["ep-2", "ep-3"])?,
        ],
    }];
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-dup-cohorts"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (dup_across_waves).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::DuplicateEndpointAcrossCohorts {
            endpoint_id: String::from("ep-2"),
        })
    );
    let dup_across_rings = [
        RingBuildSpec {
            template: valid_tpl.clone(),
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        },
        RingBuildSpec {
            template: valid_tpl.clone(),
            wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-4"])?],
        },
    ];
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-dup-rings"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (dup_across_rings).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::DuplicateEndpointAcrossCohorts {
            endpoint_id: String::from("ep-1"),
        })
    );

    // Wrong cohort digest rejected in CampaignRevision::new.
    let bad_digest_spec = [RingBuildSpec {
        template: valid_tpl,
        wave_cohorts: vec![(valid_cohort.0, Sha256Digest::from_bytes([0xee; 32]))],
    }];
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-1"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (bad_digest_spec).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::CohortDigestMismatch)
    );

    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from(" "),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (valid_spec).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::InvalidField {
            field: "campaign_id"
        })
    );
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-1"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from(" "),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (valid_spec).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::InvalidField {
            field: "catalog_snapshot_id"
        })
    );
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-1"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::new(),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (valid_spec).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::InvalidField {
            field: "artifact_ids"
        })
    );
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-1"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::EmptyCampaignStructure)
    );

    // Challenge nonce validator rejects short, oversized, whitespace, and low-diversity inputs.
    assert_eq!(
        validate_challenge_nonce("short-nonce"),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(
        validate_challenge_nonce(&"a".repeat(32)),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(
        validate_challenge_nonce("a1b2c3d4e5f60718 93a4b5c6d7e8f90"),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(
        validate_challenge_nonce(&"a1b2c3d4e5f60718".repeat(9)),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(validate_challenge_nonce(NONCE_A), Ok(()));

    // State machine and epoch exhaustion checks (fail-closed to terminal Halted on u64::MAX).
    let ep1_signer = principal("agent-ep-1")?;
    let mut camp = build_multi_wave_campaign()?;
    assert!(matches!(
        camp.pause(1_000, String::from(NONCE_A)),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-1",
            expected_endpoint_signer: &ep1_signer,
            receipt: None,
            lease_expires_at_secs: 100,
            clock_uncertainty_secs: 10,
            now_secs: 50,
        })?,
        EffectivePauseStatus::NotPaused
    );
    camp.activate()?;
    assert!(matches!(
        camp.activate(),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(
        camp.pause(1_000, String::from("  ")),
        Err(PatchError::WeakChallengeNonce)
    );
    camp.set_epoch_for_test(u64::MAX);
    assert_eq!(
        camp.pause(1_500, String::from(NONCE_B)),
        Err(PatchError::EpochExhausted)
    );
    // Pause overflow transitions fail-closed to terminal Halted so activate() cannot resume.
    assert_eq!(camp.state(), CampaignState::Halted);
    assert_eq!(camp.rings()[0].state(), RingState::Halted);
    assert!(!camp.can_issue_or_renew_lease(u64::MAX));
    assert!(matches!(
        camp.activate(),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    let mut camp_halt_max = build_multi_wave_campaign()?;
    camp_halt_max.activate()?;
    camp_halt_max.set_epoch_for_test(u64::MAX);
    assert_eq!(
        camp_halt_max.halt(1_600, String::from(NONCE_C)),
        Err(PatchError::EpochExhausted)
    );
    assert_eq!(camp_halt_max.state(), CampaignState::Halted);
    assert_eq!(camp_halt_max.rings()[0].state(), RingState::Halted);
    assert!(!camp_halt_max.can_issue_or_renew_lease(u64::MAX));

    // Gate-triggered halt at u64::MAX also transitions both campaign and ring fail-closed.
    let mut camp_gate_max = build_multi_wave_campaign()?;
    camp_gate_max.activate()?;
    camp_gate_max.set_epoch_for_test(u64::MAX);
    let [cohort_a, ..] = camp_gate_max.rings()[0].waves() else {
        return Err(PatchError::InvalidCampaignState {
            reason: "missing initial cohort",
        });
    };
    let cohort_a_digest = cohort_a.cohort_digest();
    let unhealthy = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Fail),
        observed_at_secs: 1_000,
    }];
    let halt_max_obs = GateObservation {
        counts: CohortCounts {
            verified_succeeded: 2,
            ..CohortCounts::default()
        },
        health_signals: &unhealthy,
        cohort_digest: cohort_a_digest,
        content_digest: camp_gate_max.content_digest(),
        now_secs: 1_000,
    };
    assert_eq!(
        camp_gate_max.evaluate_active_ring_gate(&halt_max_obs, "weak"),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(
        camp_gate_max.evaluate_active_ring_gate(&halt_max_obs, NONCE_D),
        Err(PatchError::EpochExhausted)
    );
    assert_eq!(camp_gate_max.state(), CampaignState::Halted);
    assert_eq!(camp_gate_max.rings()[0].state(), RingState::Halted);
    assert!(camp_gate_max.rings()[0].soak_clock().is_none());
    assert!(!camp_gate_max.can_issue_or_renew_lease(u64::MAX));

    let mut camp2 = build_multi_wave_campaign()?;
    camp2.activate()?;
    assert_eq!(
        camp2.halt(1_200, String::from(" ")),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(camp2.halt(1_200, String::from(NONCE_D))?, 2);
    assert_eq!(
        camp2.halt(1_201, String::from(NONCE_D)),
        Err(PatchError::ChallengeNonceReused)
    );
    assert!(matches!(
        camp2.halt(1_201, String::from(NONCE_E)),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(
        camp2.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-1",
            expected_endpoint_signer: &ep1_signer,
            receipt: None,
            lease_expires_at_secs: i64::MAX,
            clock_uncertainty_secs: 10,
            now_secs: 0,
        }),
        Err(PatchError::TimestampOverflow)
    );
    assert_eq!(
        camp2.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-1",
            expected_endpoint_signer: &ep1_signer,
            receipt: None,
            lease_expires_at_secs: 0,
            clock_uncertainty_secs: u64::MAX,
            now_secs: 0,
        }),
        Err(PatchError::TimestampOverflow)
    );

    // Blank or zero pause receipt fields fail closed.
    for bad in [
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from(" "),
            campaign_revision: 1,
            content_digest: default_content_digest(),
            endpoint_id: String::from("ep-1"),
            signer_id: ep1_signer.clone(),
            campaign_epoch: 1,
            issued_at_secs: 1_000,
            nonce: String::from(NONCE_A),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-1"),
            campaign_revision: 0,
            content_digest: default_content_digest(),
            endpoint_id: String::from("ep-1"),
            signer_id: ep1_signer.clone(),
            campaign_epoch: 1,
            issued_at_secs: 1_000,
            nonce: String::from(NONCE_A),
        },
        PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-1"),
            campaign_revision: 1,
            content_digest: default_content_digest(),
            endpoint_id: String::from("ep-1"),
            signer_id: ep1_signer.clone(),
            campaign_epoch: 0,
            issued_at_secs: 1_000,
            nonce: String::from(NONCE_A),
        },
    ] {
        assert_eq!(
            verify_pause_receipt(bad),
            Err(PatchError::InvalidField {
                field: "pause_receipt"
            })
        );
    }
    assert_eq!(
        verify_pause_receipt(PauseReceipt {
            tenant_id: tenant(),
            campaign_id: String::from("camp-1"),
            campaign_revision: 1,
            content_digest: default_content_digest(),
            endpoint_id: String::from("ep-1"),
            signer_id: ep1_signer.clone(),
            campaign_epoch: 1,
            issued_at_secs: 1_000,
            nonce: String::from("  "),
        }),
        Err(PatchError::WeakChallengeNonce)
    );

    // Cross-domain signature confusion and signer-purpose isolation across dedicated
    // SignatureDomain::PatchPauseReceipt, SignatureDomain::PatchReversalFixture, and
    // SignatureDomain::Evidence domains fail closed.
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let t = tenant();
    let shared_keys = signer_keys("shared-evidence", 0x99);
    let fixture_auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &ep1_signer,
        purpose: SignerPurpose::ReversalFixture,
        trusted_keys: &shared_keys,
    }];
    let receipt_auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &ep1_signer,
        purpose: SignerPurpose::PauseReceipt,
        trusted_keys: &shared_keys,
    }];
    let receipt = PauseReceipt {
        tenant_id: t.clone(),
        campaign_id: String::from("camp-1"),
        campaign_revision: 1,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        signer_id: ep1_signer.clone(),
        campaign_epoch: 1,
        issued_at_secs: 1_000,
        nonce: String::from(NONCE_A),
    };
    let receipt_payload = encode_pause_receipt_payload(&receipt)?;
    let receipt_env = sign_envelope(
        SignatureDomain::PatchPauseReceipt,
        receipt_payload.clone(),
        &shared_keys,
    )?;
    let receipt_in_evidence =
        sign_envelope(SignatureDomain::Evidence, receipt_payload, &shared_keys)?;
    assert!(matches!(
        VerifiedPauseReceipt::verify(
            receipt.clone(),
            &receipt_in_evidence,
            &receipt_auth,
            &crypto
        ),
        Err(PatchError::CryptoPolicy(_))
    ));
    let fixture_att = ReversalFixtureAttestation {
        tenant_id: t.clone(),
        fixture_id: String::from("rev-cross"),
        fixture_digest: Sha256Digest::from_bytes([0x33; 32]),
        content_digest: default_content_digest(),
        mechanism: MechanismGuarantee::AtomicImage,
        support_profile_id: String::from("linux-systemd-x86_64"),
        signer_id: ep1_signer.clone(),
        verified_at_secs: 1_000,
    };
    let fixture_payload = encode_reversal_fixture_payload(&fixture_att)?;
    assert_eq!(
        VerifiedReversalFixture::verify(fixture_att.clone(), &receipt_env, &fixture_auth, &crypto),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    let fixture_env = sign_envelope(
        SignatureDomain::PatchReversalFixture,
        fixture_payload.clone(),
        &shared_keys,
    )?;
    let fixture_in_evidence =
        sign_envelope(SignatureDomain::Evidence, fixture_payload, &shared_keys)?;
    assert!(matches!(
        VerifiedReversalFixture::verify(
            fixture_att.clone(),
            &fixture_in_evidence,
            &fixture_auth,
            &crypto
        ),
        Err(PatchError::CryptoPolicy(_))
    ));
    assert_eq!(
        VerifiedPauseReceipt::verify(receipt.clone(), &fixture_env, &receipt_auth, &crypto),
        Err(PatchError::UnverifiedCatalogSignature)
    );
    // Purpose mismatch (fixture signer cannot sign pause receipts).
    assert_eq!(
        VerifiedPauseReceipt::verify(receipt.clone(), &receipt_env, &fixture_auth, &crypto),
        Err(PatchError::UnauthorizedSigner)
    );

    // Cross-tenant signer entry rejected on pause receipt verification.
    let foreign_tenant = TenantId::from_bytes([0x99; 16]);
    let foreign_auth = [AuthorizedSigner {
        tenant_id: &foreign_tenant,
        principal_id: &ep1_signer,
        purpose: SignerPurpose::PauseReceipt,
        trusted_keys: &shared_keys,
    }];
    assert_eq!(
        VerifiedPauseReceipt::verify(receipt, &receipt_env, &foreign_auth, &crypto),
        Err(PatchError::UnauthorizedSigner)
    );
    Ok(())
}

#[test]
fn pinned_timezone_rules_digest_and_dst_window_resolution() -> Result<(), PatchError> {
    let mut rules = PinnedTimezoneRules {
        timezone_id: String::from("Europe/Paris"),
        timezone_rules_digest: Sha256Digest::from_bytes([0x00; 32]),
        base_offset_secs: 3_600,
        transitions: vec![
            TzTransition {
                utc_epoch_secs: 10_000,
                offset_before_secs: 3_600,
                offset_after_secs: 7_200,
            },
            TzTransition {
                utc_epoch_secs: 50_000,
                offset_before_secs: 7_200,
                offset_after_secs: 3_600,
            },
        ],
    };
    // Unpinned digest fails closed against an expected pin.
    let expected_digest = compute_pinned_timezone_rules_digest(&rules)?;
    assert_eq!(
        verify_pinned_timezone_rules(&rules, &expected_digest),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );
    assert_eq!(
        resolve_pinned_window_instants(&[14_000], &rules, &expected_digest),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );

    // Pin exact computed digest and resolve standard, spring-forward gap (skipped), and
    // fall-back fold (earlier offset).
    rules.timezone_rules_digest = expected_digest;
    verify_pinned_timezone_rules(&rules, &expected_digest)?;
    let resolved = resolve_pinned_window_instants(
        &[
            10_000,         // standard (+3600) -> 6_400 UTC
            10_000 + 5_000, // spring-forward gap (local 13_600..17_200) -> skipped
            50_000 + 5_000, // fall-back fold (local 53_600..57_200) -> earlier offset
        ],
        &rules,
        &expected_digest,
    )?;
    assert_eq!(
        resolved,
        vec![
            SelectedInstant {
                local_wall_secs: 10_000,
                utc_epoch_secs: 6_400,
                offset_secs: 3_600,
                resolution: InstantResolution::Unique,
            },
            SelectedInstant {
                local_wall_secs: 55_000,
                utc_epoch_secs: 47_800,
                offset_secs: 7_200,
                resolution: InstantResolution::FoldEarlierOffset,
            },
        ]
    );

    // A self-consistent tampered rules table (where both transitions and embedded
    // timezone_rules_digest were recomputed by an attacker) MUST fail closed against the
    // authoritative expected_digest pin.
    let mut tampered_rules = rules.clone();
    tampered_rules.base_offset_secs = 0;
    tampered_rules.transitions[0].offset_before_secs = 0;
    tampered_rules.timezone_rules_digest = compute_pinned_timezone_rules_digest(&tampered_rules)?;
    assert_ne!(tampered_rules.timezone_rules_digest, expected_digest);
    assert_eq!(
        verify_pinned_timezone_rules(&tampered_rules, &expected_digest),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );
    assert_eq!(
        resolve_pinned_window_instants(&[10_000], &tampered_rules, &expected_digest),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );

    // MaintenanceWindowRegistry::resolve_pinned_window_instants verifies against the
    // registry-pinned timezone digest and commits pinned_timezone_digests into the registry
    // digest.
    let base_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-tz-pin"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        base_registry.resolve_pinned_window_instants(&[10_000], &rules),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );
    let mut pinned_registry = base_registry.clone();
    pinned_registry
        .pinned_timezone_digests
        .insert(rules.timezone_id.clone(), expected_digest);
    assert_ne!(
        compute_window_registry_digest(&base_registry)?,
        compute_window_registry_digest(&pinned_registry)?
    );
    assert_eq!(
        pinned_registry.resolve_pinned_window_instants(&[10_000], &rules)?,
        vec![SelectedInstant {
            local_wall_secs: 10_000,
            utc_epoch_secs: 6_400,
            offset_secs: 3_600,
            resolution: InstantResolution::Unique,
        }]
    );
    assert_eq!(
        pinned_registry.resolve_pinned_window_instants(&[10_000], &tampered_rules),
        Err(PatchError::TimezoneRulesDigestMismatch)
    );

    // Invalid timezone identifier keys in pinned_timezone_digests fail closed during hashing.
    let mut invalid_tz_registry = base_registry;
    invalid_tz_registry
        .pinned_timezone_digests
        .insert(String::from("bad tz!"), expected_digest);
    assert_eq!(
        compute_window_registry_digest(&invalid_tz_registry),
        Err(PatchError::Window(WindowError::InvalidTimezoneId))
    );
    Ok(())
}

#[test]
fn reboot_hour_boundaries_active_wave_and_delivery_key_validation() -> Result<(), PatchError> {
    // Equal Range bounds fail closed (callers must choose Disabled or AllDay explicitly).
    let equal_bounds = RebootDeadlinePolicy {
        deadline_utc_secs: 10_000,
        grace_period_secs: 600,
        max_user_deferrals: 3,
        active_hours: ActiveHoursWindow::Range {
            start_hour: 23,
            end_hour: 23,
        },
        expedite: false,
    };
    assert_eq!(
        evaluate_reboot_action(&equal_bounds, 5_000, 23, 0, false),
        Err(PatchError::InvalidField { field: "hour" })
    );
    // Exact hour 23 boundary is valid for local_hour, start_hour, and end_hour.
    let boundary_policy = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 0,
            end_hour: 23,
        },
        ..equal_bounds
    };
    assert_eq!(
        evaluate_reboot_action(&boundary_policy, 5_000, 23, 0, false)?,
        RebootAction::RebootNow
    );
    assert_eq!(
        evaluate_reboot_action(&boundary_policy, 5_000, 22, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );
    // Each hour field above 23 fails independently (not only when all three exceed 23).
    assert_eq!(
        evaluate_reboot_action(&boundary_policy, 5_000, 24, 0, false),
        Err(PatchError::InvalidField { field: "hour" })
    );
    let bad_start = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 24,
            end_hour: 23,
        },
        ..boundary_policy
    };
    assert_eq!(
        evaluate_reboot_action(&bad_start, 5_000, 12, 0, false),
        Err(PatchError::InvalidField { field: "hour" })
    );
    let bad_end = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 23,
            end_hour: 24,
        },
        ..boundary_policy
    };
    assert_eq!(
        evaluate_reboot_action(&bad_end, 5_000, 12, 0, false),
        Err(PatchError::InvalidField { field: "hour" })
    );

    // Active-hours end boundary is strictly exclusive for both daytime and midnight-wrapping windows.
    let daytime_policy = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 8,
            end_hour: 18,
        },
        ..boundary_policy
    };
    assert_eq!(
        evaluate_reboot_action(&daytime_policy, 5_000, 17, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );
    assert_eq!(
        evaluate_reboot_action(&daytime_policy, 5_000, 18, 0, false)?,
        RebootAction::RebootNow
    );
    let overnight_policy = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 22,
            end_hour: 6,
        },
        ..boundary_policy
    };
    assert_eq!(
        evaluate_reboot_action(&overnight_policy, 5_000, 5, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );
    assert_eq!(
        evaluate_reboot_action(&overnight_policy, 5_000, 6, 0, false)?,
        RebootAction::RebootNow
    );

    // User deferral remaining count decrements strictly (`max_user_deferrals - deferrals_used - 1`).
    assert_eq!(
        evaluate_reboot_action(&daytime_policy, 5_000, 10, 1, true)?,
        RebootAction::DeferAllowed {
            remaining_deferrals: 1,
        }
    );

    // CampaignRevision::active_wave returns the active wave of the active ring.
    let campaign = build_multi_wave_campaign()?;
    let active_wave = campaign.active_wave();
    assert!(active_wave.is_some());
    if let Some(wave) = active_wave {
        assert_eq!(wave.wave_index(), 0);
        assert!(wave.pinned_cohort().contains("ep-1"));
    }

    // EndpointExecutionLedger::record_delivery rejects blank endpoint_id and blank idempotency_key independently.
    let mut ledger = EndpointExecutionLedger::new();
    let active_camp = build_active_campaign_with_params(
        "camp-1",
        1,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &active_camp,
            "  ",
            "idem-1",
            1,
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::InvalidField {
            field: "execution_key",
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &active_camp,
            "ep-1",
            "  ",
            1,
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::InvalidField {
            field: "execution_key",
        })
    );
    Ok(())
}

#[test]
fn window_registry_digest_rejects_invalid_revision_interval_and_memberships()
-> Result<(), PatchError> {
    let blank_rev_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("   "),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&blank_rev_registry),
        Err(PatchError::InvalidField {
            field: "window_revision_id",
        })
    );
    let invalid_interval_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-bad"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("site:a"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            interval: WindowInterval {
                start_utc: 2_000,
                end_utc: 2_000,
            },
        }],
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&invalid_interval_registry),
        Err(PatchError::Window(WindowError::InvalidWindowInterval))
    );
    let blank_membership_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-bad-mem"),
        windows: Vec::new(),
        endpoint_scope_memberships: memberships(&[("ep-1", &["  "])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&blank_membership_registry),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );
    Ok(())
}

#[test]
fn cosignature_encoder_rejects_empty_and_blank_component_fields() -> Result<(), PatchError> {
    let empty_env = CoSignatureEnvelope {
        domain: SignatureDomain::Evidence,
        suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        subject_sha256: Sha256Digest::from_bytes([0x11; 32]),
        subject_sha512: munio_contracts::digest::Sha512Digest::from_bytes([0x22; 64]),
        canonical_subject: vec![0x01],
        components: Vec::new(),
    };
    assert_eq!(
        encode_cosignature_artifact(&empty_env),
        Err(PatchError::InvalidField {
            field: "signature_envelope",
        })
    );
    let keys = signer_keys("cov-signer", 0x44);
    let mut blank_comp_env = sign_envelope(SignatureDomain::Evidence, vec![0x01], &keys)?;
    if let Some(comp) = blank_comp_env.components.first_mut() {
        comp.key_id = String::from("  ");
    }
    assert_eq!(
        encode_cosignature_artifact(&blank_comp_env),
        Err(PatchError::InvalidField {
            field: "signature_envelope",
        })
    );
    Ok(())
}

#[test]
fn campaign_structure_guards_and_accessors_preserve_fields() -> Result<(), PatchError> {
    let bad_tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from(" "),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-bad-tpl"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: bad_tpl,
                wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
            }],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::InvalidField {
            field: "ring_template",
        })
    );
    let empty_waves_tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-empty-cohorts"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: empty_waves_tpl,
                wave_cohorts: Vec::new(),
            }],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::EmptyCampaignStructure)
    );

    let camp = build_multi_wave_campaign()?;
    assert_eq!(camp.tenant_id(), &tenant());
    assert!(camp.artifact_ids().contains("pkg-1"));
    assert_eq!(camp.recovery_plan().class, RecoveryClass::TestedReversal);
    assert_eq!(camp.rings()[0].ring_index(), 0);
    assert_eq!(camp.rings()[1].ring_index(), 1);
    assert_eq!(camp.rings()[0].gate_policy().minimum_sample, 2);
    let [cohort_zero, cohort_one] = camp.rings()[0].waves() else {
        return Err(PatchError::EmptyCampaignStructure);
    };
    assert_eq!(cohort_zero.wave_index(), 0);
    assert_eq!(cohort_one.wave_index(), 1);
    assert_eq!(cohort_zero.window_revision_id(), "win-rev-1");
    assert_eq!(
        cohort_zero.window_registry_digest(),
        Sha256Digest::from_bytes([0xa1; 32])
    );

    let non_default_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-rev-two"),
        revision: 2,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-2"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("canary"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-rev-1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: false,
        now_secs: 1_000,
    })?;
    assert_eq!(non_default_camp.revision(), 2);
    assert!(!non_default_camp.strict_stop());
    Ok(())
}

#[test]
fn gate_evaluation_and_admission_fail_closed_on_invalid_state_and_tenant() -> Result<(), PatchError>
{
    let mut camp = build_multi_wave_campaign()?;
    let obs_base = GateObservation {
        now_secs: 1_000,
        cohort_digest: Sha256Digest::from_bytes([0xee; 32]),
        content_digest: default_content_digest(),
        counts: CohortCounts {
            verified_succeeded: 0,
            offline: 2,
            ..CohortCounts::default()
        },
        health_signals: &[],
    };
    assert!(matches!(
        camp.evaluate_active_ring_gate(&obs_base, NONCE_A),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    camp.activate()?;
    assert_eq!(
        camp.evaluate_active_ring_gate(&obs_base, NONCE_A),
        Err(PatchError::CohortDigestMismatch)
    );
    let [initial_cohort, ..] = camp.rings()[0].waves() else {
        return Err(PatchError::EmptyCampaignStructure);
    };
    let initial_digest = initial_cohort.cohort_digest();
    let healthy = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let insuff = camp.evaluate_active_ring_gate(
        &GateObservation {
            now_secs: 1_000,
            cohort_digest: initial_digest,
            content_digest: default_content_digest(),
            counts: CohortCounts {
                verified_succeeded: 0,
                offline: 2,
                ..CohortCounts::default()
            },
            health_signals: &healthy,
        },
        NONCE_A,
    )?;
    assert!(matches!(
        insuff.decision,
        GateDecision::InsufficientEvidence { .. }
    ));
    assert_eq!(camp.rings()[0].state(), RingState::Active);
    assert!(camp.rings()[0].soak_clock().is_none());

    let soak_eval = camp.evaluate_active_ring_gate(
        &GateObservation {
            now_secs: 1_000,
            cohort_digest: initial_digest,
            content_digest: default_content_digest(),
            counts: CohortCounts {
                verified_succeeded: 2,
                ..CohortCounts::default()
            },
            health_signals: &healthy,
        },
        NONCE_A,
    )?;
    assert!(matches!(soak_eval.decision, GateDecision::Soaking { .. }));
    assert_eq!(camp.rings()[0].state(), RingState::Soaking);
    assert!(camp.rings()[0].soak_clock().is_some());

    let draft_camp = build_multi_wave_campaign()?;
    let scopes = BTreeSet::from([String::from("site:a")]);
    let empty_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: Vec::new(),
        endpoint_scope_memberships: memberships(&[("ep-1", &["site:a"])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let rec_plan = valid_recovery(None)?;
    let env = ExecutionEnvironment::PersistentHost;
    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: false,
        require_ac_power: false,
        min_battery_percent: 0,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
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
    let base_admit = EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_epoch: 1,
        lease_revision: 1,
        lease_content_digest: default_content_digest(),
        endpoint_online: true,
        now_secs: 1_000,
        start_utc_secs: 1_000,
        max_duration_secs: 60,
        safe_stop_margin_secs: 30,
        window_registry: &empty_registry,
        candidate_recovery_plan: &rec_plan,
        environment: &env,
        power_policy: &power_policy,
        power_state: &power_state,
        safety_input: &safety_input,
    };
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            tenant_id: TenantId::from_bytes([0x99; 16]),
            ..base_admit.clone()
        }),
        Err(PatchError::TenantMismatch)
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_id: "  ",
            ..base_admit.clone()
        }),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );
    assert!(matches!(
        draft_camp.admit_endpoint_execution(&base_admit),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    Ok(())
}

#[test]
fn ledger_rejects_stale_or_future_epochs_and_evidence_handles_reboot_pending()
-> Result<(), PatchError> {
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp_reg = build_active_campaign_with_params(
        "camp-reg",
        1,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    camp_reg.set_epoch_for_test(2);
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_reg,
            "ep-1",
            "idem-reg",
            2,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_reg,
            "ep-1",
            "idem-reg",
            1,
            EndpointExecutionState::FailedTerminal,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_reg,
            "ep-1",
            "idem-reg",
            3,
            EndpointExecutionState::FailedTerminal,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 3,
        })
    );

    let signer = principal("svc:patch-engine")?;
    let policy_digest = Sha256Digest::from_bytes([0x77; 32]);
    let zero_rev_rec = EndpointExecutionRecord {
        tenant_id: tenant(),
        campaign_id: String::from("camp-zero"),
        campaign_revision: 0,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        idempotency_key: String::from("idem-zero"),
        campaign_epoch: 1,
        retry_ordinal: 1,
        admitted_window: default_admitted_window(),
        admitted_window_revision_id: String::from("win-rev-1"),
        admitted_window_registry_digest: Sha256Digest::from_bytes([0u8; 32]),
        state: EndpointExecutionState::RebootPending,
        attempt: 1,
    };
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            &zero_rev_rec,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &ComplianceEvidenceMetadata {
                record_id: "ev-zero",
                signer_id: &signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-15T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
        ),
        Err(PatchError::InvalidField {
            field: "campaign_revision",
        })
    );
    let reboot_pending_rec = EndpointExecutionRecord {
        campaign_revision: 1,
        ..zero_rev_rec
    };
    let reboot_payload = build_patch_compliance_evidence_signing_payload(
        &reboot_pending_rec,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        &ComplianceEvidenceMetadata {
            record_id: "ev-reboot-pending",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-15T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
    )?;
    let reboot_payload_str = String::from_utf8_lossy(&reboot_payload);
    assert!(reboot_payload_str.contains("\"status\":\"unknown\""));
    Ok(())
}

#[test]
fn boundary_checks_for_nonces_window_memberships_admission_and_eviction() -> Result<(), PatchError>
{
    // 1. Challenge nonce exact maximum length and exact minimum distinct byte count.
    let exact_max_nonce = "0123456789abcdef".repeat(MAX_CHALLENGE_NONCE_CHARS / 16);
    assert_eq!(exact_max_nonce.len(), MAX_CHALLENGE_NONCE_CHARS);
    validate_challenge_nonce(&exact_max_nonce)?;
    let over_max_nonce = format!("{exact_max_nonce}z");
    assert_eq!(
        validate_challenge_nonce(&over_max_nonce),
        Err(PatchError::WeakChallengeNonce)
    );

    let exact_min_distinct = "abcdefghabcdefghabcdefghabcdefgh";
    assert_eq!(exact_min_distinct.len(), MIN_CHALLENGE_NONCE_CHARS);
    validate_challenge_nonce(exact_min_distinct)?;
    assert_eq!(
        validate_challenge_nonce("abcdefgabcdefgabcdefgabcdefgaaaa"),
        Err(PatchError::WeakChallengeNonce)
    );

    // 2. Window registry digest rejects blank endpoint_id, empty scope set, and blank scope.
    let valid_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("site:a"),
        },
        interval: WindowInterval::new(1_000, 2_000)?,
        gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
    };
    let blank_ep_reg = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-blank-ep"),
        windows: vec![valid_window.clone()],
        endpoint_scope_memberships: memberships(&[("   ", &["site:a"])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&blank_ep_reg),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );
    let empty_scopes_reg = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-empty-scopes"),
        windows: vec![valid_window.clone()],
        endpoint_scope_memberships: memberships(&[("ep-1", &[])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&empty_scopes_reg),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );
    let blank_scope_reg = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-blank-scope"),
        windows: vec![valid_window],
        endpoint_scope_memberships: memberships(&[("ep-1", &["  "])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    assert_eq!(
        compute_window_registry_digest(&blank_scope_reg),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );

    // 3. Admission exact backdate skew boundary (allowed) and exact window end with 0 duration (denied).
    let now_secs = 2_000;
    let min_allowed_start = now_secs - MAX_ADMISSION_START_BACKDATE_SKEW_SECS;
    let win_end = now_secs + 600;
    let boundary_registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-boundary"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("site:a"),
            },
            interval: WindowInterval::new(min_allowed_start, win_end)?,
            gate_policy_digest: Sha256Digest::from_bytes([0x12; 32]),
        }],
        endpoint_scope_memberships: memberships(&[("ep-1", &["site:a"])]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let boundary_digest = compute_window_registry_digest(&boundary_registry)?;
    let tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-boundary"),
        default_window_registry_digest: boundary_digest,
    };
    let specs = [RingBuildSpec {
        template: tpl,
        wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
    }];
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-boundary"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let scopes = BTreeSet::from([String::from("site:a")]);
    let rec_plan = valid_recovery(None)?;
    let env = ExecutionEnvironment::PersistentHost;
    let power_policy = PowerWakePolicy {
        allow_wake_on_lan: false,
        require_ac_power: false,
        min_battery_percent: 0,
    };
    let power_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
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
    let admitted = camp.admit_endpoint_execution(&EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_epoch: 1,
        lease_revision: 1,
        lease_content_digest: default_content_digest(),
        endpoint_online: true,
        now_secs,
        start_utc_secs: min_allowed_start,
        max_duration_secs: 60,
        safe_stop_margin_secs: 30,
        window_registry: &boundary_registry,
        candidate_recovery_plan: &rec_plan,
        environment: &env,
        power_policy: &power_policy,
        power_state: &power_state,
        safety_input: &safety_input,
    })?;
    assert_eq!(
        admitted.window(),
        WindowInterval::new(min_allowed_start, win_end)?
    );

    // Starting right at exclusive `win.end_utc` with zero duration and margin must be rejected.
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            tenant_id: tenant(),
            endpoint_id: "ep-1",
            idempotency_key: "idem-admit",
            endpoint_scopes: &scopes,
            lease_epoch: 1,
            lease_revision: 1,
            lease_content_digest: default_content_digest(),
            endpoint_online: true,
            now_secs: win_end,
            start_utc_secs: win_end,
            max_duration_secs: 0,
            safe_stop_margin_secs: 0,
            window_registry: &boundary_registry,
            candidate_recovery_plan: &rec_plan,
            environment: &env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safety_input,
        }),
        Err(PatchError::OutsideMaintenanceWindow)
    );

    // 4. Terminal state classification covers all variants.
    assert!(!EndpointExecutionState::Queued.is_terminal());
    assert!(!EndpointExecutionState::Dispatched.is_terminal());
    assert!(!EndpointExecutionState::Applying.is_terminal());
    assert!(!EndpointExecutionState::RebootPending.is_terminal());
    assert!(EndpointExecutionState::VerifiedSucceeded.is_terminal());
    assert!(EndpointExecutionState::FailedTerminal.is_terminal());
    assert!(EndpointExecutionState::RecoveredAfterFailure.is_terminal());

    // 5. `with_capacity_limit` enforces fair-share per-tenant headroom for max_entries > 1
    //    while capping at DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT.
    let tiny = EndpointExecutionLedger::with_capacity_limit(1)?;
    assert_eq!(tiny.capacity_limit(), 1);
    assert_eq!(tiny.per_tenant_capacity_limit(), 1);

    let pair = EndpointExecutionLedger::with_capacity_limit(2)?;
    assert_eq!(pair.capacity_limit(), 2);
    assert_eq!(pair.per_tenant_capacity_limit(), 1);

    let triple = EndpointExecutionLedger::with_capacity_limit(3)?;
    assert_eq!(triple.capacity_limit(), 3);
    assert_eq!(triple.per_tenant_capacity_limit(), 1);

    let small = EndpointExecutionLedger::with_capacity_limit(16)?;
    assert_eq!(small.capacity_limit(), 16);
    assert_eq!(small.per_tenant_capacity_limit(), 8);

    let equal = EndpointExecutionLedger::with_capacity_limit(
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT,
    )?;
    assert_eq!(
        equal.capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT
    );
    assert_eq!(
        equal.per_tenant_capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT / 2
    );

    let double_cap = DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT * 2;
    let double_ledger = EndpointExecutionLedger::with_capacity_limit(double_cap)?;
    assert_eq!(double_ledger.capacity_limit(), double_cap);
    assert_eq!(
        double_ledger.per_tenant_capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT
    );

    let large_cap = DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT * 2 + 50;
    let large = EndpointExecutionLedger::with_capacity_limit(large_cap)?;
    assert_eq!(large.capacity_limit(), large_cap);
    assert_eq!(
        large.per_tenant_capacity_limit(),
        DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT
    );

    // 6. Terminal compaction preserves full deduplication and late recovery for all terminal
    //    outcomes while keeping quota accounted; retirement pruning reclaims quota safely
    //    only after Halted/Completed with zero active non-terminal executions.
    let tenant_a = tenant();
    let tenant_b = TenantId::from_bytes([0x44; 16]);
    let mut camp_a = build_active_campaign_with_params(
        "camp-evict-a",
        1,
        tenant_a.clone(),
        default_content_digest(),
        &["ep-a1", "ep-a2"],
    )?;
    let mut camp_b = build_active_campaign_with_params(
        "camp-evict-b",
        1,
        tenant_b.clone(),
        default_content_digest(),
        &["ep-b1", "ep-b2"],
    )?;
    let mut ledger = EndpointExecutionLedger::new();
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a1",
        "idem-a1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a1",
        "idem-a1",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a2",
        "idem-a2",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a2",
        "idem-a2",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a2",
        "idem-a2",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a2",
        "idem-a2",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_b,
        "ep-b1",
        "idem-b1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_b,
        "ep-b1",
        "idem-b1",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_b,
        "ep-b1",
        "idem-b1",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;

    assert_eq!(ledger.compact_terminal_records_for_tenant(&tenant_a), 1);
    assert_eq!(ledger.tombstone_count(), 1);
    assert_eq!(ledger.tenant_entry_count(&tenant_a), 2);
    assert_eq!(ledger.tenant_entry_count(&tenant_b), 1);
    assert_eq!(ledger.len(), 3);
    assert!(!ledger.is_empty());

    // Replaying compacted VerifiedSucceeded deduplicates at same epoch and rejects rebind or re-Queue.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_a,
            "ep-a2",
            "idem-a2",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_a,
            "ep-a2",
            "idem-a2",
            2,
            EndpointExecutionState::VerifiedSucceeded,
        ),
        Err(PatchError::ExecutionEpochRebind {
            stored_epoch: 1,
            requested_epoch: 2,
        })
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_a,
            "ep-a2",
            "idem-a2",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // Compact tenant B's FailedTerminal record and verify replay blocking, late recovery, and new-key retry.
    assert_eq!(ledger.compact_terminal_records_for_tenant(&tenant_b), 1);
    assert_eq!(ledger.tombstone_count(), 2);
    assert_eq!(ledger.compact_terminal_records_for_tenant(&tenant_b), 0);
    // Same-key replay as Queued after FailedTerminal compaction is rejected.
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    // Same-key FailedTerminal replay deduplicates at epoch 1 and rejects epoch rebind.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            1,
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            2,
            EndpointExecutionState::FailedTerminal,
        ),
        Err(PatchError::ExecutionEpochRebind {
            stored_epoch: 1,
            requested_epoch: 2,
        })
    );
    // Advance camp_b epoch via pause+activate and verify late FailedTerminal -> RecoveredAfterFailure works.
    let paused_b_epoch = camp_b.pause_in_ledger(
        &mut ledger,
        1_500,
        String::from("0123456789abcdef0123456789abcdef"),
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            paused_b_epoch + 1,
            EndpointExecutionState::RecoveredAfterFailure,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: paused_b_epoch,
            presented_epoch: paused_b_epoch + 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            paused_b_epoch,
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    // Replaying RecoveredAfterFailure at same epoch deduplicates; re-Queueing same key fails.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            paused_b_epoch,
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1",
            paused_b_epoch,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    // Authorized retry with a NEW idempotency key after failure is accepted once active.
    camp_b.activate_in_ledger(&mut ledger)?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_b,
            "ep-b1",
            "idem-b1-retry-2",
            paused_b_epoch,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    // Active non-terminal execution prevents pruning even after camp_b is halted.
    camp_b.halt_in_ledger(
        &mut ledger,
        2_000,
        String::from("fedcba9876543210fedcba9876543210"),
    )?;
    assert!(matches!(
        ledger.prune_retired_campaign(&camp_b),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    // Finish the in-flight retry terminally, then prune camp_b cleanly.
    test_record_delivery(
        &mut ledger,
        &camp_b,
        "ep-b1",
        "idem-b1-retry-2",
        camp_b.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp_b)?, 2);
    assert_eq!(ledger.tenant_entry_count(&tenant_b), 0);
    assert!(!ledger.tenant_counts.contains_key(&tenant_b));
    assert_eq!(ledger.prune_retired_campaign(&camp_b)?, 0);

    // Halting camp_a while ep-a1 is still Dispatched refuses pruning; completing ep-a1 allows pruning.
    camp_a.halt_in_ledger(
        &mut ledger,
        2_100,
        String::from("1234567890abcdef1234567890abcdef"),
    )?;
    assert!(matches!(
        ledger.prune_retired_campaign(&camp_a),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    test_record_delivery(
        &mut ledger,
        &camp_a,
        "ep-a1",
        "idem-a1",
        camp_a.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp_a)?, 2);
    assert!(ledger.is_empty());
    assert_eq!(ledger.len(), 0);
    assert_eq!(ledger.tombstone_count(), 0);
    assert!(ledger.durable_succeeded.is_empty());
    Ok(())
}

#[test]
fn ledger_cohort_membership_key_bounds_ledger_backed_gate_and_evidence_check_id()
-> Result<(), PatchError> {
    let t = tenant();
    let digest_a = default_content_digest();
    let digest_b = Sha256Digest::from_bytes([0x99; 32]);
    let mut camp = build_active_campaign_with_params(
        "camp-gate-ledger",
        1,
        t.clone(),
        digest_a,
        &["ep-1", "ep-2", "ep-3", "ep-4"],
    )?;
    let mut ledger = EndpointExecutionLedger::new();

    // New deliveries reject endpoints outside the active wave's pinned cohort and oversized keys.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-outsider",
            "idem-out",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-outsider"),
        })
    );
    let long_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES + 1);
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            &long_ep,
            "idem-1",
            1,
            EndpointExecutionState::Queued
        ),
        Err(PatchError::InvalidField {
            field: "execution_key",
        })
    );
    let long_idem = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES + 1);
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-1",
            &long_idem,
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidField {
            field: "execution_key",
        })
    );
    // Campaign ID exceeding MAX_CAMPAIGN_ID_BYTES fails closed in constructor.
    assert_eq!(
        build_active_campaign_with_params(
            &"c".repeat(MAX_CAMPAIGN_ID_BYTES + 1),
            1,
            t.clone(),
            digest_a,
            &["ep-1"],
        )
        .err(),
        Some(PatchError::InvalidField {
            field: "campaign_id",
        })
    );

    // Drive ep-1 to VerifiedSucceeded (then compact it), ep-2 to FailedTerminal -> retry ->
    // VerifiedSucceeded (must stay counted in recovered_after_failure!), ep-3 to RebootPending,
    // and leave ep-4 unstarted (explicitly marked Offline).
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        test_record_delivery(&mut ledger, &camp, "ep-1", "idem-1", 1, st)?;
    }
    assert_eq!(ledger.compact_terminal_records_for_tenant(&t), 1);

    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "idem-2a",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "idem-2a",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        test_record_delivery(&mut ledger, &camp, "ep-2", "idem-2b", 1, st)?;
    }

    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::RebootPending,
    ] {
        test_record_delivery(&mut ledger, &camp, "ep-3", "idem-3", 1, st)?;
    }

    // Unstarted disposition referencing a non-cohort endpoint fails closed.
    let bad_unstarted =
        BTreeMap::from([(String::from("ep-rogue"), UnstartedEndpointStatus::Offline)]);
    assert_eq!(
        ledger.derive_active_wave_cohort_counts(&camp, &bad_unstarted),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-rogue"),
        })
    );

    let unstarted = BTreeMap::from([(String::from("ep-4"), UnstartedEndpointStatus::Offline)]);
    let counts = ledger.derive_active_wave_cohort_counts(&camp, &unstarted)?;
    assert_eq!(counts.verified_succeeded, 1);
    assert_eq!(counts.recovered_after_failure, 1);
    assert_eq!(counts.failed_terminal, 0);
    assert_eq!(counts.reboot_pending, 1);
    assert_eq!(counts.offline, 1);
    assert_eq!(counts.pending, 0);

    // Because ep-2 failed once (recovered_after_failure = 1 out of completed_sample = 2 -> 50%
    // Exceeds max_failure_rate_bps (2_000 bps): ledger-backed gate evaluation MUST halt the campaign.
    let signals = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 5_000,
    }];
    let eval = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        5_000,
        &signals,
        &unstarted,
        "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    )?;
    assert!(matches!(
        eval.decision,
        GateDecision::Halted {
            reason: GateHaltReason::FailureThresholdExceeded,
        }
    ));
    assert_eq!(camp.state(), CampaignState::Halted);

    // Compliance evidence check_id binds campaign_epoch and content_digest distinctly, and
    // stays within the 256-byte Evidence 0.2 token bound even at MAX_CAMPAIGN_ID_BYTES + u64::MAX.
    let signer = principal("patch-server-01")?;
    let policy_digest = Sha256Digest::from_bytes([0xcd; 32]);
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let rec_base = EndpointExecutionRecord {
        tenant_id: t.clone(),
        campaign_id: "c".repeat(MAX_CAMPAIGN_ID_BYTES),
        campaign_revision: u64::MAX,
        content_digest: digest_a,
        endpoint_id: String::from("ep-1"),
        idempotency_key: String::from("idem-1"),
        campaign_epoch: u64::MAX,
        retry_ordinal: 1,
        attempt: 4,
        admitted_window: default_admitted_window(),
        admitted_window_revision_id: String::from("win-rev-1"),
        admitted_window_registry_digest: Sha256Digest::from_bytes([0u8; 32]),
        state: EndpointExecutionState::VerifiedSucceeded,
    };
    let payload_a = build_patch_compliance_evidence_signing_payload(
        &rec_base,
        suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-max-len",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
    )?;
    let mut rec_diff_digest = rec_base.clone();
    rec_diff_digest.content_digest = digest_b;
    let payload_b = build_patch_compliance_evidence_signing_payload(
        &rec_diff_digest,
        suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-max-len",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
    )?;
    let mut rec_diff_epoch = rec_base.clone();
    rec_diff_epoch.campaign_epoch = 7;
    let payload_c = build_patch_compliance_evidence_signing_payload(
        &rec_diff_epoch,
        suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-max-len",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
    )?;
    assert_ne!(payload_a, payload_b);
    assert_ne!(payload_a, payload_c);
    assert_ne!(payload_b, payload_c);

    // Emit and validate the max-length Evidence 0.2 record through the full schema verifier.
    let ev_keys = signer_keys("evidence-max", 0x92);
    let auth = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &ev_keys,
    }];
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let env = sign_envelope(SignatureDomain::Evidence, payload_a, &ev_keys)?;
    let (emitted, _ocsf, _decision) = emit_patch_compliance_evidence(
        &rec_base,
        &ComplianceEvidenceMetadata {
            record_id: "ev-max-len",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-12T10:00:00Z",
            framework: "CIS",
            framework_version: "8.0",
            control_id: "7.3",
        },
        &env,
        &auth,
        &crypto,
    )?
    .into_parts();
    let expected_prefix = format!(
        "patch-campaign:rev-{}:epoch-{}:retry-{}:attempt-{}:exec-",
        rec_base.campaign_revision,
        rec_base.campaign_epoch,
        rec_base.retry_ordinal,
        rec_base.attempt,
    );
    // Bounded deterministic check_id format stays well under the 256-byte Evidence 0.2 limit:
    // prefix + 64 lowercase hex digest bytes.
    assert!(expected_prefix.len() + 64 <= 256);
    let emitted_text = emitted.record().to_canonical_string()?;
    assert!(emitted_text.contains(&expected_prefix));

    // Zero campaign_epoch or oversized campaign_id in a forged record fails closed.
    let mut zero_epoch = rec_base.clone();
    zero_epoch.campaign_epoch = 0;
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            &zero_epoch,
            suite,
            &ComplianceEvidenceMetadata {
                record_id: "ev-bad",
                signer_id: &signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
        ),
        Err(PatchError::InvalidField {
            field: "campaign_epoch",
        })
    );
    let mut long_camp = rec_base;
    long_camp.campaign_id = "c".repeat(MAX_CAMPAIGN_ID_BYTES + 1);
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            &long_camp,
            suite,
            &ComplianceEvidenceMetadata {
                record_id: "ev-bad",
                signer_id: &signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-12T10:00:00Z",
                framework: "CIS",
                framework_version: "8.0",
                control_id: "7.3",
            },
        ),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    Ok(())
}

#[test]
fn ledger_boundaries_isolation_and_tombstone_epoch_transitions() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::parse("00000000-0000-4000-8000-000000000002")
        .map_err(|_| PatchError::InvalidField { field: "tenant_id" })?;
    let d1 = Sha256Digest::from_bytes([0x11; 32]);
    let d2 = Sha256Digest::from_bytes([0x22; 32]);

    // Exact-length endpoint ID and idempotency key succeed; +1 and +2 exceed bounds.
    let exact_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES);
    let over1_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES + 1);
    let over2_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES + 2);
    let exact_idem = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES);

    let exact_cohort: BTreeSet<String> = [exact_ep.clone()].into_iter().collect();
    assert!(compute_cohort_digest(&exact_cohort).is_ok());
    for bad_ep in [&over1_ep, &over2_ep] {
        let bad_cohort: BTreeSet<String> = [bad_ep.clone()].into_iter().collect();
        assert_eq!(
            compute_cohort_digest(&bad_cohort),
            Err(PatchError::InvalidField {
                field: "pinned_cohort",
            })
        );
    }

    let camp_exact =
        build_active_campaign_with_params("camp-exact", 1, t1.clone(), d1, &[&exact_ep])?;
    let mut ledger = EndpointExecutionLedger::new();
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_exact,
            &exact_ep,
            &exact_idem,
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // Multi-key isolation across tenant, campaign_id, revision, and content_digest for both
    // `prune_retired_campaign` (durable_succeeded) and `derive_active_wave_cohort_counts`.
    let mut camp_target =
        build_active_campaign_with_params("camp-iso", 1, t1.clone(), d1, &["ep-1"])?;
    let camp_diff_tenant = build_active_campaign_with_params("camp-iso", 1, t2, d1, &["ep-1"])?;
    let camp_diff_id =
        build_active_campaign_with_params("camp-other", 1, t1.clone(), d1, &["ep-1"])?;
    let camp_diff_rev =
        build_active_campaign_with_params("camp-iso", 2, t1.clone(), d1, &["ep-1"])?;
    let camp_diff_rev_digest =
        build_active_campaign_with_params("camp-iso", 3, t1.clone(), d2, &["ep-1"])?;
    let camp_conflicting_digest =
        build_active_campaign_with_params("camp-iso", 1, t1.clone(), d2, &["ep-1"])?;

    let mut iso_ledger = EndpointExecutionLedger::new();
    // Record terminal failures on all 4 sibling campaigns and verify target still sees ep-1 pending.
    for foreign in [
        &camp_diff_tenant,
        &camp_diff_id,
        &camp_diff_rev,
        &camp_diff_rev_digest,
    ] {
        test_record_delivery(
            &mut iso_ledger,
            foreign,
            "ep-1",
            "idem-f",
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut iso_ledger,
            foreign,
            "ep-1",
            "idem-f",
            1,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            &mut iso_ledger,
            foreign,
            "ep-1",
            "idem-f",
            1,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            &mut iso_ledger,
            foreign,
            "ep-1",
            "idem-f",
            1,
            EndpointExecutionState::FailedTerminal,
        )?;
    }
    let derived_before =
        iso_ledger.derive_active_wave_cohort_counts(&camp_target, &BTreeMap::new())?;
    assert_eq!(derived_before.pending, 1);
    assert_eq!(derived_before.failed_terminal, 0);

    // Record durable VerifiedSucceeded on target AND all 4 sibling campaigns, then prune target.
    let mut prune_ledger = EndpointExecutionLedger::new();
    for camp in [
        &camp_target,
        &camp_diff_tenant,
        &camp_diff_id,
        &camp_diff_rev,
        &camp_diff_rev_digest,
    ] {
        test_record_delivery(
            &mut prune_ledger,
            camp,
            "ep-1",
            "idem-ok",
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut prune_ledger,
            camp,
            "ep-1",
            "idem-ok",
            1,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            &mut prune_ledger,
            camp,
            "ep-1",
            "idem-ok",
            1,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            &mut prune_ledger,
            camp,
            "ep-1",
            "idem-ok",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?;
    }
    // Presenting a different content digest for the SAME `(t1, "camp-iso", rev=1)` fails closed.
    assert_eq!(
        test_record_delivery(
            &mut prune_ledger,
            &camp_conflicting_digest,
            "ep-1",
            "idem-conflict",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-iso"),
            campaign_revision: 1,
        })
    );
    camp_target.halt_in_ledger(
        &mut prune_ledger,
        2_000,
        String::from("0123456789abcdef0123456789abcdef"),
    )?;
    assert_eq!(prune_ledger.prune_retired_campaign(&camp_target)?, 1);

    // Target's entries were pruned and its retired revision high-water mark was recorded:
    // reconstructing the retired revision fails closed with CampaignRevisionRetired, while
    // a strictly newer revision for the same campaign ID is accepted.
    let camp_target_fresh =
        build_active_campaign_with_params("camp-iso", 1, t1.clone(), d1, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut prune_ledger,
            &camp_target_fresh,
            "ep-1",
            "idem-fresh",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-iso"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );
    // Same (tenant, campaign_id, rev=1) with an alternate digest is also blocked by the
    // retired-revision HWM, while rev=3's stored ledger record remains intact.
    assert_eq!(
        test_record_delivery(
            &mut prune_ledger,
            &camp_conflicting_digest,
            "ep-1",
            "idem-replay",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-iso"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );
    assert!(
        prune_ledger
            .get(&t1, "camp-iso", 3, d2, "ep-1", "idem-ok")
            .is_some()
    );
    assert_eq!(prune_ledger.len(), 4);
    let camp_target_next =
        build_active_campaign_with_params("camp-iso", 4, t1.clone(), d1, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut prune_ledger,
            &camp_target_next,
            "ep-1",
            "idem-rev4",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    // Distinct-tenant, distinct-campaign, and strictly newer sibling campaigns retained
    // their durable_succeeded lock untouched.
    for foreign in [&camp_diff_tenant, &camp_diff_id, &camp_diff_rev] {
        assert_eq!(
            test_record_delivery(
                &mut prune_ledger,
                foreign,
                "ep-1",
                "idem-replay",
                1,
                EndpointExecutionState::Queued,
            ),
            Err(PatchError::EndpointExecutionAlreadyCompleted {
                endpoint_id: String::from("ep-1"),
            })
        );
    }

    // Compacted tombstone at epoch 2 rejects epoch 1 (< tombstone.campaign_epoch) and accepts
    // epoch 2 (== tombstone.campaign_epoch) for FailedTerminal -> RecoveredAfterFailure.
    let mut camp_tomb =
        build_active_campaign_with_params("camp-tomb-epoch", 1, t1.clone(), d1, &["ep-1"])?;
    camp_tomb.pause(1_500, String::from("f0e1d2c3b4a5968778695a4b3c2d1e0f"))?;
    camp_tomb.activate()?;
    assert_eq!(camp_tomb.epoch(), 2);

    let mut tomb_ledger = EndpointExecutionLedger::new();
    test_record_delivery(
        &mut tomb_ledger,
        &camp_tomb,
        "ep-1",
        "idem-t",
        2,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut tomb_ledger,
        &camp_tomb,
        "ep-1",
        "idem-t",
        2,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut tomb_ledger,
        &camp_tomb,
        "ep-1",
        "idem-t",
        2,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut tomb_ledger,
        &camp_tomb,
        "ep-1",
        "idem-t",
        2,
        EndpointExecutionState::FailedTerminal,
    )?;
    assert_eq!(tomb_ledger.compact_terminal_records_for_tenant(&t1), 1);
    assert_eq!(
        test_record_delivery(
            &mut tomb_ledger,
            &camp_tomb,
            "ep-1",
            "idem-t",
            1,
            EndpointExecutionState::RecoveredAfterFailure,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut tomb_ledger,
            &camp_tomb,
            "ep-1",
            "idem-t",
            2,
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    Ok(())
}

#[test]
fn power_guard_rejects_out_of_range_battery_and_normalizes_sentinels() -> Result<(), PatchError> {
    assert_eq!(EndpointPowerState::normalize_battery_percent(0), Some(0));
    assert_eq!(EndpointPowerState::normalize_battery_percent(50), Some(50));
    assert_eq!(
        EndpointPowerState::normalize_battery_percent(100),
        Some(100)
    );
    assert_eq!(EndpointPowerState::normalize_battery_percent(101), None);
    assert_eq!(EndpointPowerState::normalize_battery_percent(255), None);

    let policy = PowerWakePolicy {
        allow_wake_on_lan: false,
        require_ac_power: false,
        min_battery_percent: 50,
    };
    let off_ac = |battery_percent: Option<u8>| EndpointPowerState {
        is_awake: true,
        on_ac_power: false,
        battery_percent,
    };
    let on_ac = |battery_percent: Option<u8>| EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent,
    };

    assert!(matches!(
        check_power_wake_guard(&policy, &off_ac(None)),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert!(matches!(
        check_power_wake_guard(&policy, &off_ac(Some(0))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert!(matches!(
        check_power_wake_guard(&policy, &off_ac(Some(49))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert_eq!(check_power_wake_guard(&policy, &off_ac(Some(50))), Ok(()));
    assert_eq!(check_power_wake_guard(&policy, &off_ac(Some(100))), Ok(()));
    assert!(matches!(
        check_power_wake_guard(&policy, &off_ac(Some(101))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert!(matches!(
        check_power_wake_guard(&policy, &off_ac(Some(255))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));

    // On AC power, valid readings pass while malformed >100 telemetry still fails closed.
    assert_eq!(check_power_wake_guard(&policy, &on_ac(None)), Ok(()));
    assert_eq!(check_power_wake_guard(&policy, &on_ac(Some(0))), Ok(()));
    assert_eq!(check_power_wake_guard(&policy, &on_ac(Some(100))), Ok(()));
    assert!(matches!(
        check_power_wake_guard(&policy, &on_ac(Some(101))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    assert!(matches!(
        check_power_wake_guard(&policy, &on_ac(Some(255))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));

    // Normalized unknown platform sentinel (255 -> None) blocks off-AC execution.
    assert!(matches!(
        check_power_wake_guard(
            &policy,
            &off_ac(EndpointPowerState::normalize_battery_percent(255)),
        ),
        Err(PatchError::PowerGuardBlocked { .. })
    ));

    // Invalid policy threshold (> 100) fails closed even on AC power.
    let bad_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: false,
        min_battery_percent: 101,
    };
    assert_eq!(
        check_power_wake_guard(&bad_policy, &on_ac(Some(100))),
        Err(PatchError::InvalidField {
            field: "min_battery_percent",
        })
    );
    // Exact boundary 100 is valid.
    let full_policy = PowerWakePolicy {
        allow_wake_on_lan: false,
        require_ac_power: false,
        min_battery_percent: 100,
    };
    assert_eq!(
        check_power_wake_guard(&full_policy, &off_ac(Some(100))),
        Ok(())
    );
    assert!(matches!(
        check_power_wake_guard(&full_policy, &off_ac(Some(99))),
        Err(PatchError::PowerGuardBlocked { .. })
    ));
    Ok(())
}

#[test]
fn ledger_capacity_admission_reservation_and_multi_tenant_fair_share() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x44; 16]);
    let t3 = TenantId::from_bytes([0x33; 16]);
    let digest = default_content_digest();

    // 1. Six-endpoint campaign on global=8 / per_tenant=4 is rejected upfront before queuing.
    let mut ledger = EndpointExecutionLedger::with_capacity_limit(8)?;
    assert_eq!(ledger.capacity_limit(), 8);
    assert_eq!(ledger.per_tenant_capacity_limit(), 4);
    let camp6 = build_active_campaign_with_params(
        "camp-six",
        1,
        t1.clone(),
        digest,
        &["ep-1", "ep-2", "ep-3", "ep-4", "ep-5", "ep-6"],
    )?;
    assert_eq!(camp6.total_cohort_endpoints(), 6);
    assert_eq!(
        ledger.validate_campaign_capacity(&camp6, 0),
        Err(PatchError::InvalidField {
            field: "max_attempts_per_endpoint",
        })
    );
    assert_eq!(
        ledger.validate_campaign_capacity(&camp6, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 4,
        })
    );
    assert_eq!(
        ledger.admit_campaign(&camp6, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 4,
        })
    );
    assert_eq!(ledger.len(), 0);

    // 2. Admitting a 2-endpoint campaign with 2 attempts/endpoint reserves 4 slots so retries
    //    succeed even while a second tenant tries to consume remaining global capacity.
    let mut camp2 =
        build_active_campaign_with_params("camp-two", 1, t1.clone(), digest, &["ep-1", "ep-2"])?;
    assert_eq!(ledger.admit_campaign(&camp2, 2)?, 4);
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 0);
    assert_eq!(ledger.remaining_global_capacity(), 4);
    // Re-admitting with the same budget is idempotent.
    assert_eq!(ledger.admit_campaign(&camp2, 2)?, 4);

    // Tenant 2 can reserve and use the remaining 4 slots, but cannot steal tenant 1's slots.
    let camp_t2_5 = build_active_campaign_with_params(
        "camp-t2-5",
        1,
        t2.clone(),
        digest,
        &["a", "b", "c", "d", "e"],
    )?;
    assert_eq!(
        ledger.admit_campaign(&camp_t2_5, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 4,
        })
    );
    let camp_t2_4 = build_active_campaign_with_params(
        "camp-t2-4",
        1,
        t2.clone(),
        digest,
        &["a", "b", "c", "d"],
    )?;
    assert_eq!(ledger.admit_campaign(&camp_t2_4, 1)?, 4);
    assert_eq!(ledger.remaining_global_capacity(), 0);
    // Tenant 3 cannot reserve or insert when global capacity is fully committed.
    let camp_t3_1 = build_active_campaign_with_params("camp-t3-1", 1, t3.clone(), digest, &["z1"])?;
    assert_eq!(
        ledger.validate_campaign_capacity(&camp_t3_1, 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 8 })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_t3_1,
            "z1",
            "idem-z1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 8 })
    );

    // Tenant 1 uses 3 of its 4 reserved slots (ep-1 fails + retries, ep-2 succeeds).
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1-retry",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1-retry",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1-retry",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "k1-retry",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-2",
        "k2",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-2",
        "k2",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-2",
        "k2",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-2",
        "k2",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;

    // Retiring and pruning camp2 releases all 3 actual entries plus the 1 unused retry slot.
    camp2.halt_in_ledger(
        &mut ledger,
        2_000,
        String::from("0123456789abcdef0123456789abcdef"),
    )?;
    assert!(matches!(
        ledger.admit_campaign(&camp2, 1),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(ledger.prune_retired_campaign(&camp2)?, 3);
    assert_eq!(ledger.remaining_global_capacity(), 4);
    assert_eq!(ledger.remaining_tenant_capacity(&t3), 4);

    // 3. Explicit multi-tenant fair-share contract (`with_fair_share(9, 3)`):
    //    tenants 1 and 2 filling their full quota leave a full 3-slot share for tenant 3.
    assert_eq!(
        EndpointExecutionLedger::with_fair_share(0, 1).err(),
        Some(PatchError::InvalidField {
            field: "max_entries",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::with_fair_share(9, 0).err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::with_fair_share(2, 3).err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    let mut fair = EndpointExecutionLedger::with_fair_share(9, 3)?;
    assert_eq!(fair.capacity_limit(), 9);
    assert_eq!(fair.per_tenant_capacity_limit(), 3);
    let c1 =
        build_active_campaign_with_params("fair-1", 1, t1.clone(), digest, &["e1", "e2", "e3"])?;
    let c2 =
        build_active_campaign_with_params("fair-2", 1, t2.clone(), digest, &["e1", "e2", "e3"])?;
    let c3 =
        build_active_campaign_with_params("fair-3", 1, t3.clone(), digest, &["e1", "e2", "e3"])?;
    assert_eq!(fair.admit_campaign(&c1, 1)?, 3);
    assert_eq!(fair.admit_campaign(&c2, 1)?, 3);
    assert_eq!(fair.remaining_tenant_capacity(&t3), 3);
    assert_eq!(fair.admit_campaign(&c3, 1)?, 3);
    for ep in ["e1", "e2", "e3"] {
        assert_eq!(
            test_record_delivery(&mut fair, &c3, ep, ep, 1, EndpointExecutionState::Queued)?,
            DeliveryOutcome::AcceptedNew
        );
    }
    Ok(())
}

#[test]
fn retired_campaign_high_water_mark_blocks_reconstructed_replay_after_pruning()
-> Result<(), PatchError> {
    let t = tenant();
    let digest = default_content_digest();
    let mut ledger = EndpointExecutionLedger::new();

    let mut camp_v1 =
        build_active_campaign_with_params("camp-retire", 1, t.clone(), digest, &["ep-1"])?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-1",
        "k-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-1",
        "k-1",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-1",
        "k-1",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_v1,
        "ep-1",
        "k-1",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;

    camp_v1.halt_in_ledger(
        &mut ledger,
        2_000,
        String::from("fedcba9876543210fedcba9876543210"),
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp_v1)?, 1);
    assert_eq!(
        ledger.retired_revision_high_water_mark(&t, "camp-retire"),
        Some(1)
    );

    // Reconstruct an identical campaign revision and activate it: ledger must reject redelivery.
    let camp_v1_rebuilt =
        build_active_campaign_with_params("camp-retire", 1, t.clone(), digest, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v1_rebuilt,
            "ep-1",
            "k-replay-after-prune",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-retire"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );
    assert_eq!(
        ledger.validate_campaign_capacity(&camp_v1_rebuilt, 1),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-retire"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );

    // Strictly newer revision (rev 2) is allowed cleanly.
    let mut camp_v2 =
        build_active_campaign_with_params("camp-retire", 2, t.clone(), digest, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_v2,
            "ep-1",
            "k-v2",
            1,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    test_record_delivery(
        &mut ledger,
        &camp_v2,
        "ep-1",
        "k-v2",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    camp_v2.halt_in_ledger(
        &mut ledger,
        3_000,
        String::from("00112233445566778899aabbccddeeff"),
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp_v2)?, 1);
    assert_eq!(
        ledger.retired_revision_high_water_mark(&t, "camp-retire"),
        Some(2)
    );

    // Restoring the high-water mark into a fresh ledger after restart preserves protection.
    let mut restarted = EndpointExecutionLedger::new();
    assert_eq!(
        restarted.record_retired_revision_high_water_mark(t.clone(), "  ", 2),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(
        restarted.record_retired_revision_high_water_mark(t.clone(), "camp-retire", 0),
        Err(PatchError::InvalidField { field: "revision" })
    );
    restarted.record_retired_revision_high_water_mark(t.clone(), "camp-retire", 2)?;
    assert_eq!(
        test_record_delivery(
            &mut restarted,
            &camp_v1_rebuilt,
            "ep-1",
            "k-after-restart",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-retire"),
            presented_revision: 1,
            retired_high_water_mark: 2,
        })
    );
    Ok(())
}

#[test]
fn late_failure_in_promoted_wave_halts_subsequent_gate_evaluation() -> Result<(), PatchError> {
    let t = tenant();
    let digest = default_content_digest();
    let win_digest = Sha256Digest::from_bytes([0xa1; 32]);

    let ring_policy = GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 3,
            denominator: 4,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 1,
            denominator: 10,
        }),
        minimum_sample: 3,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 300,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("crash-rate"),
            max_age_secs: 300,
        }],
        default_signal_max_age_secs: 120,
    };

    let specs = [RingBuildSpec {
        template: RingTemplate {
            name: String::from("ring-0"),
            gate_policy: ring_policy,
            default_window_revision_id: String::from("win-rev-1"),
            default_window_registry_digest: win_digest,
        },
        wave_cohorts: vec![
            cohort_with_digest(&["ep-1", "ep-2", "ep-3", "ep-4"])?,
            cohort_with_digest(&["ep-5", "ep-6", "ep-7", "ep-8"])?,
        ],
    }];

    let mut campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-late-fail"),
        revision: 1,
        tenant_id: t,
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: digest,
        recovery_plan: valid_recovery(None)?,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    campaign.activate()?;

    let mut ledger = EndpointExecutionLedger::new();
    // First rollout slice: ep-1, ep-2, ep-3 succeed; ep-4 stays RebootPending (outstanding).
    for ep in ["ep-1", "ep-2", "ep-3"] {
        test_record_delivery(
            &mut ledger,
            &campaign,
            ep,
            ep,
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut ledger,
            &campaign,
            ep,
            ep,
            1,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            &mut ledger,
            &campaign,
            ep,
            ep,
            1,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            &mut ledger,
            &campaign,
            ep,
            ep,
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?;
    }
    test_record_delivery(
        &mut ledger,
        &campaign,
        "ep-4",
        "ep-4",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &campaign,
        "ep-4",
        "ep-4",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &campaign,
        "ep-4",
        "ep-4",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &campaign,
        "ep-4",
        "ep-4",
        1,
        EndpointExecutionState::RebootPending,
    )?;

    let sig_t1 = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let soak_eval = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &sig_t1,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert!(matches!(soak_eval.decision, GateDecision::Soaking { .. }));

    let sig_t2 = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_060,
    }];
    let promote_eval = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_060,
        &sig_t2,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert!(matches!(
        promote_eval.decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(campaign.active_wave().map(|w| w.wave_index()), Some(1));

    // Outstanding ep-4 from the promoted initial slice now transitions to FailedTerminal.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &campaign,
            "ep-4",
            "ep-4",
            1,
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Transitioned
    );

    // Next gate evaluation on the following slice must halt immediately due to the prior late failure.
    let sig_t3 = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let halt_eval = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &sig_t3,
        &BTreeMap::new(),
        "aaaa1111bbbb2222cccc3333dddd4444",
    )?;
    assert_eq!(
        halt_eval.decision,
        GateDecision::Halted {
            reason: GateHaltReason::FailureThresholdExceeded,
        }
    );
    assert_eq!(campaign.state(), CampaignState::Halted);
    assert_eq!(campaign.epoch(), 2);
    assert_eq!(
        campaign.pause_challenge_nonce(),
        Some("aaaa1111bbbb2222cccc3333dddd4444")
    );

    // Cross-ring cumulative breach: ring 0 allows 25% (1/4 late failure ok for ring 0),
    // ring 1 allows 20% (1/5 failure == 20% ok for ring 1 alone), cumulative 2/9 = 22.2% > 20%
    // halts via cumulative check.
    let cum_specs = [
        RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: GatePolicy {
                    min_success_rate: RationalThreshold {
                        numerator: 3,
                        denominator: 4,
                    },
                    max_failure_rate: Some(RationalThreshold {
                        numerator: 1,
                        denominator: 4,
                    }),
                    minimum_sample: 3,
                    required_soak_secs: 60,
                    max_evaluation_gap_secs: 300,
                    required_signals: vec![RequiredHealthSignal {
                        signal_id: String::from("crash-rate"),
                        max_age_secs: 300,
                    }],
                    default_signal_max_age_secs: 120,
                },
                default_window_revision_id: String::from("win-rev-1"),
                default_window_registry_digest: win_digest,
            },
            wave_cohorts: vec![cohort_with_digest(&["r0-1", "r0-2", "r0-3", "r0-4"])?],
        },
        RingBuildSpec {
            template: RingTemplate {
                name: String::from("r1"),
                gate_policy: GatePolicy {
                    min_success_rate: RationalThreshold {
                        numerator: 4,
                        denominator: 5,
                    },
                    max_failure_rate: Some(RationalThreshold {
                        numerator: 1,
                        denominator: 5,
                    }),
                    minimum_sample: 4,
                    required_soak_secs: 60,
                    max_evaluation_gap_secs: 300,
                    required_signals: vec![RequiredHealthSignal {
                        signal_id: String::from("crash-rate"),
                        max_age_secs: 300,
                    }],
                    default_signal_max_age_secs: 120,
                },
                default_window_revision_id: String::from("win-rev-1"),
                default_window_registry_digest: win_digest,
            },
            wave_cohorts: vec![cohort_with_digest(&[
                "r1-1", "r1-2", "r1-3", "r1-4", "r1-5",
            ])?],
        },
    ];
    let mut cum_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-cum-halt"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: digest,
        recovery_plan: valid_recovery(None)?,
        ring_specs: (cum_specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    cum_camp.activate()?;
    let mut cum_ledger = EndpointExecutionLedger::new();
    for ep in ["r0-1", "r0-2", "r0-3"] {
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?;
    }
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r0-4",
        "r0-4",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r0-4",
        "r0-4",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r0-4",
        "r0-4",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r0-4",
        "r0-4",
        1,
        EndpointExecutionState::RebootPending,
    )?;
    let _ = cum_camp.evaluate_active_ring_gate_from_ledger(
        &mut cum_ledger,
        1_000,
        &sig_t1,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    let promoted = cum_camp.evaluate_active_ring_gate_from_ledger(
        &mut cum_ledger,
        1_060,
        &sig_t2,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert!(matches!(promoted.decision, GateDecision::Promote { .. }));
    assert_eq!(cum_camp.active_ring_index(), 1);

    // Ring 0 ep r0-4 fails late (1/4 == 25%, within ring 0's 1/4 ceiling).
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r0-4",
        "r0-4",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    // Ring 1 ep r1-1..r1-4 succeed and r1-5 fails (1/5 == 20%, within ring 1's 1/5 ceiling).
    for ep in ["r1-1", "r1-2", "r1-3", "r1-4"] {
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            &mut cum_ledger,
            &cum_camp,
            ep,
            ep,
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?;
    }
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r1-5",
        "r1-5",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut cum_ledger,
        &cum_camp,
        "r1-5",
        "r1-5",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;

    // Cumulative 2/9 (22.2%) exceeds ring 1's 1/5 (20%) ceiling and halts!
    let cum_halt = cum_camp.evaluate_active_ring_gate_from_ledger(
        &mut cum_ledger,
        1_100,
        &sig_t3,
        &BTreeMap::new(),
        "99998888777766665555444433332222",
    )?;
    assert_eq!(
        cum_halt.decision,
        GateDecision::Halted {
            reason: GateHaltReason::FailureThresholdExceeded,
        }
    );
    assert_eq!(cum_camp.state(), CampaignState::Halted);
    Ok(())
}

#[test]
fn mutation_hardening_ledger_fair_share_retired_hwm_and_failure_boundaries()
-> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x55; 16]);

    // with_fair_share accepts exact boundary min_concurrent_tenants == max_entries.
    let exact_fs = EndpointExecutionLedger::with_fair_share(4, 4)?;
    assert_eq!(exact_fs.max_entries, 4);
    assert_eq!(exact_fs.max_entries_per_tenant, 1);

    // record_retired_revision_high_water_mark enforces exact MAX_CAMPAIGN_ID_BYTES boundary
    // and increments retired_tenant_counts up to the per-tenant retired cap.
    let mut retired_ledger = EndpointExecutionLedger::new();
    retired_ledger.max_retired_campaigns_per_tenant = 2;
    let max_id = "c".repeat(MAX_CAMPAIGN_ID_BYTES);
    let over_by_one = "c".repeat(MAX_CAMPAIGN_ID_BYTES + 1);
    let over_by_two = "c".repeat(MAX_CAMPAIGN_ID_BYTES + 2);
    retired_ledger.record_retired_revision_high_water_mark(t1.clone(), max_id.clone(), 5)?;
    assert_eq!(
        retired_ledger.retired_revision_high_water_mark(&t1, &max_id),
        Some(5)
    );
    // Same campaign with lower revision keeps 5; higher revision advances to 9 without
    // consuming a second per-tenant retired slot.
    retired_ledger.record_retired_revision_high_water_mark(t1.clone(), max_id.clone(), 3)?;
    assert_eq!(
        retired_ledger.retired_revision_high_water_mark(&t1, &max_id),
        Some(5)
    );
    retired_ledger.record_retired_revision_high_water_mark(t1.clone(), max_id.clone(), 9)?;
    assert_eq!(
        retired_ledger.retired_revision_high_water_mark(&t1, &max_id),
        Some(9)
    );
    assert_eq!(
        retired_ledger.record_retired_revision_high_water_mark(t1.clone(), over_by_one, 1),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(
        retired_ledger.record_retired_revision_high_water_mark(t1.clone(), over_by_two, 1),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    retired_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-b", 1)?;
    assert_eq!(
        retired_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-c", 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );

    // campaign_entry_count matches strictly on all 4 identity fields (tenant, campaign_id,
    // campaign_revision, content_digest).
    let mk_digest = |b: u8| Sha256Digest::from_bytes([b; 32]);
    let win_digest = mk_digest(0xBB);
    let base_key = CampaignIdentityKey {
        tenant_id: t1.clone(),
        campaign_id: String::from("camp-match"),
        campaign_revision: 2,
        content_digest: mk_digest(0xA1),
    };
    let mut count_ledger = EndpointExecutionLedger::new();
    let make_camp = |tid: TenantId, cid: &str, rev: u64, cd: Sha256Digest| {
        let mut gp = gate_policy();
        gp.minimum_sample = 1;
        gp.required_soak_secs = 60;
        gp.max_failure_rate = RationalThreshold::new(1, 2).ok();
        let rings = [RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gp,
                default_window_revision_id: String::from("win-rev-1"),
                default_window_registry_digest: win_digest,
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2", "ep-3"])?],
        }];
        let rec = valid_recovery_for_tenant_and_digest(tid.clone(), None, cd)?;
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from(cid),
            revision: rev,
            tenant_id: tid,
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: cd,
            recovery_plan: rec,
            ring_specs: (rings).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok::<_, PatchError>(camp)
    };
    let c_base = make_camp(t1.clone(), "camp-match", 2, mk_digest(0xA1))?;
    let c_diff_tenant = make_camp(t2.clone(), "camp-match", 2, mk_digest(0xA1))?;
    let c_diff_id = make_camp(t1.clone(), "camp-other", 2, mk_digest(0xA1))?;
    let c_diff_rev = make_camp(t1.clone(), "camp-match", 3, mk_digest(0xA1))?;
    let c_diff_digest = make_camp(t1.clone(), "camp-match", 2, mk_digest(0xA2))?;
    for c in [&c_base, &c_diff_tenant, &c_diff_id] {
        test_record_delivery(
            &mut count_ledger,
            c,
            "ep-1",
            "ep-1",
            1,
            EndpointExecutionState::Queued,
        )?;
    }
    // Different revision on a distinct endpoint (`ep-3`) is admitted without colliding with
    // `c_base`'s active execution on `ep-1`; same revision with a different digest fails closed.
    test_record_delivery(
        &mut count_ledger,
        &c_diff_rev,
        "ep-3",
        "ep-3",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(
        test_record_delivery(
            &mut count_ledger,
            &c_diff_digest,
            "ep-3",
            "ep-3",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-match"),
            campaign_revision: 2,
        })
    );
    test_record_delivery(
        &mut count_ledger,
        &c_base,
        "ep-2",
        "ep-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(count_ledger.campaign_entry_count(&base_key), 2);

    // Production kernel gate evaluation rejects empty, padded, and duplicate signal IDs
    // while accepting multiple distinct canonical IDs.
    let mut gate_camp = c_base;
    let valid_two = [
        HealthSignalObservation {
            signal_id: "sig-a",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
        HealthSignalObservation {
            signal_id: "sig-b",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
    ];
    let _ = gate_camp.evaluate_active_ring_gate_from_ledger(
        &mut count_ledger,
        1_000,
        &valid_two,
        &BTreeMap::new(),
        NONCE_A,
    )?;
    let empty_id = [HealthSignalObservation {
        signal_id: "",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    assert_eq!(
        gate_camp.evaluate_active_ring_gate_from_ledger(
            &mut count_ledger,
            1_010,
            &empty_id,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );
    let padded_id = [HealthSignalObservation {
        signal_id: " sig-a",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    assert_eq!(
        gate_camp.evaluate_active_ring_gate_from_ledger(
            &mut count_ledger,
            1_010,
            &padded_id,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );
    let dup_id = [
        HealthSignalObservation {
            signal_id: "sig-a",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
        HealthSignalObservation {
            signal_id: "sig-a",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
    ];
    assert_eq!(
        gate_camp.evaluate_active_ring_gate_from_ledger(
            &mut count_ledger,
            1_010,
            &dup_id,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );

    // failure_threshold_breached exact boundaries across full denominator and completed sample.
    let mut pol = gate_policy();
    pol.minimum_sample = 5;
    pol.required_soak_secs = 60;
    pol.max_failure_rate = Some(RationalThreshold::new(3, 10)?);
    let make_sum = |succ: u64, errs: u64, pend: u64| CohortSummary {
        denominator: succ + errs + pend,
        numerator: succ,
        total_failures: errs,
        completed_sample: succ + errs,
    };
    // Full denominator exact boundary (30% == 30%): not breached.
    assert!(!failure_threshold_breached(make_sum(7, 3, 0), &pol));
    // Full denominator strictly above threshold (40% and 50% > 30%), even with
    // completed_sample < minimum_sample (full_breached=true, sample_breached=false).
    assert!(failure_threshold_breached(make_sum(0, 4, 6), &pol));
    assert!(failure_threshold_breached(make_sum(0, 5, 5), &pol));
    // Completed sample below minimum_sample (50% > 30% on sample, 20% <= 30% on full cohort):
    // not breached because sample_breached requires completed_sample >= minimum_sample.
    assert!(!failure_threshold_breached(make_sum(2, 2, 6), &pol));
    // Completed sample meets minimum_sample (5): full 20% <= 30% (false), sample 40% > 30%
    // (true) -> breached via sample_breached.
    assert!(failure_threshold_breached(make_sum(3, 2, 5), &pol));
    // Completed sample 60% > 30% while full 30% == 30% (false) -> breached via sample.
    assert!(failure_threshold_breached(make_sum(2, 3, 5), &pol));
    // Completed sample exact boundary (30% == 30%) with pending=10 (full 15% <= 30%):
    // neither full nor sample is strictly greater -> not breached.
    assert!(!failure_threshold_breached(make_sum(7, 3, 10), &pol));
    // Completed sample strictly above threshold (40% > 30%) while full 20% <= 30%.
    assert!(failure_threshold_breached(make_sum(6, 4, 10), &pol));
    // Completed sample strictly above threshold (50% > 30%) while full 25% <= 30%.
    assert!(failure_threshold_breached(make_sum(5, 5, 10), &pol));

    // Active slice is never double-counted into cumulative_counts during prior_scan:
    // single ring with 1 slice of 4 hosts, minimum_sample = 3, max_failure_rate = 25%.
    // 1 error + 1 success + 2 pending => full = 25% (not breached), completed_sample = 2
    // (< minimum_sample 3, so sample 50% does NOT breach). If the active slice were mistakenly
    // scanned in prior_scan, cumulative_counts would double to completed_sample = 4 >= 3 and
    // falsely halt!
    let mut active_pol = gate_policy();
    active_pol.minimum_sample = 3;
    active_pol.required_soak_secs = 60;
    active_pol.max_failure_rate = Some(RationalThreshold::new(1, 4)?);
    active_pol.required_signals = vec![RequiredHealthSignal {
        signal_id: String::from("crash-rate"),
        max_age_secs: 300,
    }];
    let mut single_wave_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-no-double-count"),
        revision: 1,
        tenant_id: t1.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: mk_digest(0xC1),
        recovery_plan: valid_recovery_for_tenant_and_digest(t1.clone(), None, mk_digest(0xC1))?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: active_pol,
                default_window_revision_id: String::from("win-rev-1"),
                default_window_registry_digest: win_digest,
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2", "ep-3", "ep-4"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    single_wave_camp.activate()?;
    let mut sw_ledger = EndpointExecutionLedger::new();
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-2",
        "ep-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut sw_ledger,
        &single_wave_camp,
        "ep-2",
        "ep-2",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    let sig = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let eval = single_wave_camp.evaluate_active_ring_gate_from_ledger(
        &mut sw_ledger,
        1_000,
        &sig,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert_eq!(
        eval.decision,
        GateDecision::InsufficientEvidence {
            completed_sample: 2,
            minimum_sample: 3,
        }
    );
    Ok(())
}

#[test]
fn overlapping_revision_retirement_fails_closed_while_older_revision_active()
-> Result<(), PatchError> {
    let t = tenant();
    let win_digest = Sha256Digest::from_bytes([0xbb; 32]);
    let make_rev =
        |rev: u64, digest_byte: u8, endpoints: &[&str]| -> Result<CampaignRevision, PatchError> {
            let cd = Sha256Digest::from_bytes([digest_byte; 32]);
            let mut gp = gate_policy();
            gp.minimum_sample = 1;
            gp.required_soak_secs = 60;
            gp.max_failure_rate = RationalThreshold::new(1, 2).ok();
            let rings = [RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gp,
                    default_window_revision_id: String::from("win-rev-1"),
                    default_window_registry_digest: win_digest,
                },
                wave_cohorts: vec![cohort_with_digest(endpoints)?],
            }];
            let rec = valid_recovery_for_tenant_and_digest(t.clone(), None, cd)?;
            let mut camp = CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from("camp-overlap"),
                revision: rev,
                tenant_id: t.clone(),
                catalog_snapshot_id: String::from("snap-1"),
                artifact_ids: BTreeSet::from([String::from("pkg-1")]),
                content_digest: cd,
                recovery_plan: rec,
                ring_specs: (rings).to_vec(),
                strict_stop: true,
                now_secs: 1_000,
            })?;
            camp.activate()?;
            Ok(camp)
        };

    let mut ledger = EndpointExecutionLedger::new();
    let rev1_same_digest = make_rev(1, 0xa1, &["ep-1"])?;
    let mut rev2_same_digest = make_rev(2, 0xa1, &["ep-2"])?;
    let mut rev3_diff_digest = make_rev(3, 0xa2, &["ep-3"])?;

    // Start rev 1 on ep-1 (active, non-terminal).
    test_record_delivery(
        &mut ledger,
        &rev1_same_digest,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &rev1_same_digest,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Dispatched,
    )?;

    // Run rev 2 (same content digest) and rev 3 (distinct content digest) to terminal state and halt both.
    test_record_delivery(
        &mut ledger,
        &rev2_same_digest,
        "ep-2",
        "ep-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &rev2_same_digest,
        "ep-2",
        "ep-2",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    rev2_same_digest.halt_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;

    test_record_delivery(
        &mut ledger,
        &rev3_diff_digest,
        "ep-3",
        "ep-3",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &rev3_diff_digest,
        "ep-3",
        "ep-3",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    rev3_diff_digest.halt_in_ledger(&mut ledger, 2_000, String::from(NONCE_B))?;

    // Retiring rev 2 or rev 3 MUST fail closed while rev 1 has an active execution, regardless of
    // whether content_digest matches or differs, and on BOTH prune_retired_campaign and
    // record_retired_revision_high_water_mark.
    assert!(matches!(
        ledger.prune_retired_campaign(&rev2_same_digest),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        ledger.prune_retired_campaign(&rev3_diff_digest),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        ledger.record_retired_revision_high_water_mark(t.clone(), "camp-overlap", 2),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        ledger.record_retired_revision_high_water_mark(t.clone(), "camp-overlap", 1),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(ledger.retired_campaign_count(), 0);

    // Rev 1 can still complete its active delivery cleanly without tripping a retired HWM.
    test_record_delivery(
        &mut ledger,
        &rev1_same_digest,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &rev1_same_digest,
        "ep-1",
        "ep-1",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;

    // Once rev 1 is terminal, rev 3 retirement succeeds, purges all superseded revisions
    // 1..=3 from live ledger state, and permanently blocks new rev 1..=3 executions while
    // still permitting rev 4.
    assert_eq!(ledger.prune_retired_campaign(&rev3_diff_digest)?, 3);
    assert!(ledger.records.is_empty());
    assert_eq!(ledger.retired_campaign_count(), 1);
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1_same_digest,
            "ep-1",
            "ep-1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-overlap"),
            presented_revision: 1,
            retired_high_water_mark: 3,
        })
    );
    let rev4 = make_rev(4, 0xa3, &["ep-4"])?;
    test_record_delivery(
        &mut ledger,
        &rev4,
        "ep-4",
        "ep-4",
        1,
        EndpointExecutionState::Queued,
    )?;
    Ok(())
}

#[test]
fn o1_capacity_and_reservation_accounting_tracks_scale_and_pruning() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x66; 16]);
    let win_digest = Sha256Digest::from_bytes([0xbb; 32]);
    let make_camp =
        |tid: TenantId, cid: &str, endpoints: &[&str]| -> Result<CampaignRevision, PatchError> {
            let cd = Sha256Digest::from_bytes([0xc3; 32]);
            let mut gp = gate_policy();
            gp.minimum_sample = 1;
            gp.required_soak_secs = 60;
            gp.max_failure_rate = RationalThreshold::new(1, 2).ok();
            let rings = [RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gp,
                    default_window_revision_id: String::from("win-rev-1"),
                    default_window_registry_digest: win_digest,
                },
                wave_cohorts: vec![cohort_with_digest(endpoints)?],
            }];
            let rec = valid_recovery_for_tenant_and_digest(tid.clone(), None, cd)?;
            let mut camp = CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from(cid),
                revision: 1,
                tenant_id: tid,
                catalog_snapshot_id: String::from("snap-1"),
                artifact_ids: BTreeSet::from([String::from("pkg-1")]),
                content_digest: cd,
                recovery_plan: rec,
                ring_specs: (rings).to_vec(),
                strict_stop: true,
                now_secs: 1_000,
            })?;
            camp.activate()?;
            Ok(camp)
        };

    // 120 reserved campaigns of 2 endpoints each (240 reserved slots) across two tenants.
    let mut ledger = EndpointExecutionLedger::with_capacity_limits(245, 160)?;
    let mut t1_camps = Vec::new();
    for idx in 0..80usize {
        let c = make_camp(t1.clone(), &format!("camp-t1-{idx:03}"), &["ep-a", "ep-b"])?;
        ledger.admit_campaign(&c, 1)?;
        t1_camps.push(c);
    }
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 0);
    assert_eq!(ledger.remaining_global_capacity(), 85);

    let mut t2_camps = Vec::new();
    for idx in 0..40usize {
        let c = make_camp(t2.clone(), &format!("camp-t2-{idx:03}"), &["ep-a", "ep-b"])?;
        ledger.admit_campaign(&c, 1)?;
        t2_camps.push(c);
    }
    // Global cap is 245 with 240 committed (160 for t1 + 80 for t2), so t2's remaining
    // effective capacity is min(per_tenant_remaining=80, global_remaining=5) = 5.
    assert_eq!(ledger.remaining_tenant_capacity(&t2), 5);
    assert_eq!(ledger.remaining_global_capacity(), 5);

    // Recording deliveries consumes reserved slots without changing committed totals.
    for c in &t1_camps[..10] {
        test_record_delivery(
            &mut ledger,
            c,
            "ep-a",
            "ep-a",
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut ledger,
            c,
            "ep-b",
            "ep-b",
            1,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut ledger,
            c,
            "ep-a",
            "ep-a",
            1,
            EndpointExecutionState::FailedTerminal,
        )?;
        test_record_delivery(
            &mut ledger,
            c,
            "ep-b",
            "ep-b",
            1,
            EndpointExecutionState::FailedTerminal,
        )?;
    }
    assert_eq!(ledger.len(), 20);
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 0);
    assert_eq!(ledger.remaining_global_capacity(), 5);

    // Compacting terminal records converts them to tombstones while keeping total
    // ledger occupancy and committed capacity unchanged.
    let compacted = ledger.compact_terminal_records_for_tenant(&t1);
    assert_eq!(compacted, 20);
    assert_eq!(ledger.len(), 20);
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 0);
    assert_eq!(ledger.remaining_global_capacity(), 5);
    // Halt & prune the first 10 campaigns and verify all 20 tombstone slots are reclaimed.
    for c in &mut t1_camps[..10] {
        c.halt_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;
        assert_eq!(ledger.prune_retired_campaign(c)?, 2);
    }
    assert_eq!(ledger.len(), 0);
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 20);
    assert_eq!(ledger.remaining_global_capacity(), 25);

    // Recording a delivery on an un-admitted campaign consumes unreserved capacity directly.
    let unreserved = make_camp(t1.clone(), "camp-unreserved", &["ep-x"])?;
    test_record_delivery(
        &mut ledger,
        &unreserved,
        "ep-x",
        "ep-x",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(ledger.remaining_tenant_capacity(&t1), 19);
    assert_eq!(ledger.remaining_global_capacity(), 24);
    let unreserved_key = CampaignIdentityKey {
        tenant_id: unreserved.tenant_id().clone(),
        campaign_id: unreserved.campaign_id().to_owned(),
        campaign_revision: unreserved.revision(),
        content_digest: unreserved.content_digest(),
    };
    assert_eq!(ledger.campaign_entry_count(&unreserved_key), 1);
    Ok(())
}

#[test]
fn canonical_campaign_id_grammar_enforced_across_entry_points() -> Result<(), PatchError> {
    // Valid canonical IDs with alphanumerics, '.', '_', '-' pass.
    for ok_id in ["camp-1", "patch.2026_12-01", "A0_b9.c-Z"] {
        assert_eq!(validate_campaign_id(ok_id), Ok(()));
    }

    // Invalid IDs: empty, oversized, whitespace, colon/slash delimiters, non-ASCII.
    let over_max = "a".repeat(MAX_CAMPAIGN_ID_BYTES + 1);
    for bad_id in [
        "",
        " ",
        "camp 1",
        "camp\t1",
        "camp:1",
        "camp/1",
        "camp@1",
        "camp\u{00e9}",
        over_max.as_str(),
    ] {
        assert_eq!(
            validate_campaign_id(bad_id),
            Err(PatchError::InvalidField {
                field: "campaign_id",
            })
        );
        assert_eq!(
            CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from(bad_id),
                revision: 1,
                tenant_id: tenant(),
                catalog_snapshot_id: String::from("snap-1"),
                artifact_ids: BTreeSet::from([String::from("pkg-1")]),
                content_digest: default_content_digest(),
                recovery_plan: valid_recovery(None)?,
                ring_specs: vec![RingBuildSpec {
                    template: RingTemplate {
                        name: String::from("r0"),
                        gate_policy: gate_policy(),
                        default_window_revision_id: String::from("w1"),
                        default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                    },
                    wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
                }],
                strict_stop: true,
                now_secs: 1_000,
            }),
            Err(PatchError::InvalidField {
                field: "campaign_id",
            })
        );
        let mut ledger = EndpointExecutionLedger::new();
        assert_eq!(
            ledger.record_retired_revision_high_water_mark(tenant(), bad_id, 1),
            Err(PatchError::InvalidField {
                field: "campaign_id",
            })
        );
        assert_eq!(
            verify_pause_receipt(PauseReceipt {
                tenant_id: tenant(),
                campaign_id: String::from(bad_id),
                campaign_revision: 1,
                content_digest: default_content_digest(),
                endpoint_id: String::from("ep-1"),
                signer_id: principal("agent-ep-1")?,
                campaign_epoch: 1,
                issued_at_secs: 1_000,
                nonce: String::from(NONCE_A),
            }),
            Err(PatchError::InvalidField {
                field: "pause_receipt",
            })
        );
    }

    // Evidence builder also rejects non-canonical campaign IDs cleanly before constructing
    // Evidence check_id tokens.
    let bad_rec = EndpointExecutionRecord {
        tenant_id: tenant(),
        campaign_id: String::from("camp:invalid/id"),
        campaign_revision: 1,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        idempotency_key: String::from("del-1"),
        campaign_epoch: 1,
        retry_ordinal: 1,
        admitted_window: default_admitted_window(),
        admitted_window_revision_id: String::from("win-rev-1"),
        admitted_window_registry_digest: Sha256Digest::from_bytes([0u8; 32]),
        state: EndpointExecutionState::VerifiedSucceeded,
        attempt: 1,
    };
    let signer = principal("svc:patch-evidence")?;
    let policy_digest = Sha256Digest::from_bytes([0x44; 32]);
    assert_eq!(
        build_patch_compliance_evidence_object(
            &bad_rec,
            &ComplianceEvidenceMetadata {
                record_id: "ev-001",
                signer_id: &signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-15T12:00:00Z",
                framework: "CIS",
                framework_version: "1.0",
                control_id: "CIS-7.1",
            },
            &EvidenceSignatureFields {
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                digest: None,
                value_b64: None,
            },
        ),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    Ok(())
}

#[test]
fn retired_campaign_limits_enforce_global_and_per_tenant_bounds() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x77; 16]);
    let t3 = TenantId::from_bytes([0x88; 16]);

    // Default limits are exposed and positive.
    let default_ledger = EndpointExecutionLedger::new();
    assert_eq!(
        default_ledger.retired_campaign_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL
    );
    assert_eq!(
        default_ledger.per_tenant_retired_campaign_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT
    );
    assert_eq!(default_ledger.retired_campaign_count(), 0);

    // Invalid limit configurations fail closed.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_limits(0, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_global",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_limits(10, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_per_tenant",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_limits(2, 3)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_per_tenant",
        })
    );

    // Global cap = 3, per-tenant cap = 2.
    let mut ledger = EndpointExecutionLedger::new().with_retired_campaign_limits(3, 2)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 1)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-b", 1)?;
    assert_eq!(ledger.retired_campaign_count(), 2);

    // Third distinct campaign for t1 hits per-tenant cap.
    assert_eq!(
        ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-c", 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    // Advancing an already-marked campaign for t1 succeeds even at per-tenant cap.
    ledger.record_retired_revision_high_water_mark(t1, "camp-a", 5)?;
    assert_eq!(ledger.retired_campaign_count(), 2);

    // Tenant t2 can take the 3rd global slot.
    ledger.record_retired_revision_high_water_mark(t2.clone(), "camp-x", 1)?;
    assert_eq!(ledger.retired_campaign_count(), 3);

    // Tenant t3 (or a 2nd distinct campaign for t2) hits the global retired-campaign cap.
    assert_eq!(
        ledger.record_retired_revision_high_water_mark(t3, "camp-z", 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );
    assert_eq!(
        ledger.record_retired_revision_high_water_mark(t2.clone(), "camp-y", 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );
    // Advancing an already-marked campaign still succeeds even when the global cap is full.
    ledger.record_retired_revision_high_water_mark(t2, "camp-x", 9)?;
    assert_eq!(ledger.retired_campaign_count(), 3);

    // Tightening limits below currently stored counts fails closed, while exact-fit and
    // equal global/per-tenant bounds succeed.
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_retired_campaign_limits(1, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_global",
        })
    );
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_retired_campaign_limits(2, 2)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_global",
        })
    );
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_retired_campaign_limits(4, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_per_tenant",
        })
    );
    let exact_fit = ledger
        .try_clone_for_test()?
        .with_retired_campaign_limits(3, 2)?;
    assert_eq!(exact_fit.retired_campaign_limit(), 3);
    assert_eq!(exact_fit.per_tenant_retired_campaign_limit(), 2);
    let equal_caps = ledger
        .try_clone_for_test()?
        .with_retired_campaign_limits(3, 3)?;
    assert_eq!(equal_caps.retired_campaign_limit(), 3);
    assert_eq!(equal_caps.per_tenant_retired_campaign_limit(), 3);
    let roomy_caps = ledger.with_retired_campaign_limits(5, 3)?;
    assert_eq!(roomy_caps.retired_campaign_count(), 3);
    Ok(())
}

#[test]
fn active_hours_window_variants_and_bounds_are_explicit_and_fail_closed() -> Result<(), PatchError>
{
    let base_policy = |active_hours| RebootDeadlinePolicy {
        active_hours,
        max_user_deferrals: 2,
        grace_period_secs: 600,
        deadline_utc_secs: 10_000,
        expedite: false,
    };

    // Disabled never suppresses reboots at any hour.
    for hour in [0, 8, 12, 23] {
        assert_eq!(
            evaluate_reboot_action(
                &base_policy(ActiveHoursWindow::Disabled),
                1_000,
                hour,
                0,
                true,
            )?,
            RebootAction::DeferAllowed {
                remaining_deferrals: 1,
            }
        );
        assert_eq!(
            evaluate_reboot_action(
                &base_policy(ActiveHoursWindow::Disabled),
                1_000,
                hour,
                0,
                false,
            )?,
            RebootAction::RebootNow
        );
    }

    // AllDay suppresses automatic reboots at every valid hour 0..=23 while still allowing user deferrals.
    for hour in [0, 8, 12, 23] {
        assert_eq!(
            evaluate_reboot_action(
                &base_policy(ActiveHoursWindow::AllDay),
                1_000,
                hour,
                0,
                false,
            )?,
            RebootAction::WaitOutsideActiveHours
        );
        assert_eq!(
            evaluate_reboot_action(
                &base_policy(ActiveHoursWindow::AllDay),
                1_000,
                hour,
                2,
                true,
            )?,
            RebootAction::WaitOutsideActiveHours
        );
    }

    // Daytime range [8, 18) suppresses 8..18 and allows 7 and 18.
    let daytime = base_policy(ActiveHoursWindow::Range {
        start_hour: 8,
        end_hour: 18,
    });
    assert_eq!(
        evaluate_reboot_action(&daytime, 1_000, 7, 0, false)?,
        RebootAction::RebootNow
    );
    assert_eq!(
        evaluate_reboot_action(&daytime, 1_000, 8, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );
    assert_eq!(
        evaluate_reboot_action(&daytime, 1_000, 17, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );
    assert_eq!(
        evaluate_reboot_action(&daytime, 1_000, 18, 0, false)?,
        RebootAction::RebootNow
    );

    // Overnight wrap range [22, 6) suppresses 22, 23, 0, 5 and allows 6 and 21.
    let overnight = base_policy(ActiveHoursWindow::Range {
        start_hour: 22,
        end_hour: 6,
    });
    for active in [22, 23, 0, 5] {
        assert_eq!(
            evaluate_reboot_action(&overnight, 1_000, active, 0, false)?,
            RebootAction::WaitOutsideActiveHours
        );
    }
    for inactive in [6, 12, 21] {
        assert_eq!(
            evaluate_reboot_action(&overnight, 1_000, inactive, 0, false)?,
            RebootAction::RebootNow
        );
    }

    // Equal bounds and out-of-range hours fail closed.
    for bad in [
        ActiveHoursWindow::Range {
            start_hour: 8,
            end_hour: 8,
        },
        ActiveHoursWindow::Range {
            start_hour: 0,
            end_hour: 0,
        },
        ActiveHoursWindow::Range {
            start_hour: 24,
            end_hour: 6,
        },
        ActiveHoursWindow::Range {
            start_hour: 8,
            end_hour: 24,
        },
    ] {
        assert_eq!(
            evaluate_reboot_action(&base_policy(bad), 1_000, 10, 0, false),
            Err(PatchError::InvalidField { field: "hour" })
        );
    }
    Ok(())
}

#[test]
fn campaign_construction_budgets_fail_closed_at_exact_limits() -> Result<(), PatchError> {
    let mk_template = |name: &str| RingTemplate {
        name: String::from(name),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
    };

    // 1. Ring count: MAX_CAMPAIGN_RINGS succeeds; MAX_CAMPAIGN_RINGS + 1 fails.
    let mut ring_specs = Vec::with_capacity(MAX_CAMPAIGN_RINGS + 1);
    for idx in 0..MAX_CAMPAIGN_RINGS {
        let ep = format!("r{idx:02}-ep0");
        ring_specs.push(RingBuildSpec {
            template: mk_template(&format!("ring-{idx:02}")),
            wave_cohorts: vec![cohort_with_digest(&[ep.as_str()])?],
        });
    }
    let max_rings_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-max-rings"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: (ring_specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    assert_eq!(max_rings_camp.rings().len(), MAX_CAMPAIGN_RINGS);

    ring_specs.push(RingBuildSpec {
        template: mk_template("ring-over"),
        wave_cohorts: vec![cohort_with_digest(&["r-over-ep0"])?],
    });
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-over-rings"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (ring_specs).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::CampaignBudgetExceeded {
            dimension: "rings",
            limit: MAX_CAMPAIGN_RINGS,
            observed: MAX_CAMPAIGN_RINGS + 1,
        })
    );

    // 2. Waves per ring: MAX_WAVES_PER_RING succeeds; MAX_WAVES_PER_RING + 1 fails.
    let mut waves = Vec::with_capacity(MAX_WAVES_PER_RING + 1);
    for idx in 0..MAX_WAVES_PER_RING {
        let ep = format!("w{idx:03}");
        waves.push(cohort_with_digest(&[ep.as_str()])?);
    }
    let max_waves_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-max-waves-per-ring"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: mk_template("ring-w"),
            wave_cohorts: waves.clone(),
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    assert_eq!(max_waves_camp.rings()[0].waves().len(), MAX_WAVES_PER_RING);

    waves.push(cohort_with_digest(&["w-over"])?);
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-over-waves-per-ring"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: mk_template("ring-w"),
                wave_cohorts: waves,
            }],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::CampaignBudgetExceeded {
            dimension: "waves_per_ring",
            limit: MAX_WAVES_PER_RING,
            observed: MAX_WAVES_PER_RING + 1,
        })
    );

    // 3. Total waves across rings: 4 * 256 = 1024 succeeds; +1 wave in 5th ring fails.
    let mut multi_ring_waves = Vec::with_capacity(5);
    let mut counter = 0usize;
    for r in 0..4usize {
        let mut r_waves = Vec::with_capacity(MAX_WAVES_PER_RING);
        for _ in 0..MAX_WAVES_PER_RING {
            let ep = format!("tw{counter:04}");
            counter += 1;
            r_waves.push(cohort_with_digest(&[ep.as_str()])?);
        }
        multi_ring_waves.push(RingBuildSpec {
            template: mk_template(&format!("r{r}")),
            wave_cohorts: r_waves,
        });
    }
    let exact_total_waves = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-exact-total-cohorts"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: (multi_ring_waves).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    assert_eq!(
        exact_total_waves.total_cohort_endpoints(),
        MAX_TOTAL_CAMPAIGN_WAVES
    );

    multi_ring_waves.push(RingBuildSpec {
        template: mk_template("r4"),
        wave_cohorts: vec![cohort_with_digest(&["tw-over"])?],
    });
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-over-total-cohorts"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: (multi_ring_waves).to_vec(),
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::CampaignBudgetExceeded {
            dimension: "total_waves",
            limit: MAX_TOTAL_CAMPAIGN_WAVES,
            observed: 1 + MAX_TOTAL_CAMPAIGN_WAVES,
        })
    );

    // Per-ring endpoint cap: a single ring pinned to one MaintenanceWindowRegistry can hold
    // at most MAX_WINDOW_REGISTRY_ENDPOINTS across its cohorts; exceeding it by one fails closed.
    let mut ring_exact_waves = Vec::with_capacity(4);
    let mut ring_ep_idx = 0usize;
    for _ in 0..4usize {
        let mut cohort = BTreeSet::new();
        for _ in 0..(MAX_WINDOW_REGISTRY_ENDPOINTS / 4) {
            cohort.insert(format!("r{ring_ep_idx:05}"));
            ring_ep_idx += 1;
        }
        let digest = compute_cohort_digest(&cohort)?;
        ring_exact_waves.push((cohort, digest));
    }
    let exact_ring_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-exact-ring-endpoints"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: mk_template("exact-ring"),
            wave_cohorts: ring_exact_waves.clone(),
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    assert_eq!(
        exact_ring_camp.total_cohort_endpoints(),
        MAX_WINDOW_REGISTRY_ENDPOINTS
    );

    let mut ring_over_waves = ring_exact_waves;
    let ring_over_cohort = BTreeSet::from([String::from("r-overflow")]);
    let ring_over_digest = compute_cohort_digest(&ring_over_cohort)?;
    ring_over_waves.push((ring_over_cohort, ring_over_digest));
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-over-ring-endpoints"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: mk_template("over-ring"),
                wave_cohorts: ring_over_waves,
            }],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "endpoint_scope_memberships",
            limit: MAX_WINDOW_REGISTRY_ENDPOINTS,
            observed: MAX_WINDOW_REGISTRY_ENDPOINTS + 1,
        })
    );

    // Total endpoints: MAX_ENDPOINTS_PER_CAMPAIGN succeeds across bounded rings and cohorts
    // (sixteen rings of four cohorts of 1,024 endpoints = 65,536, staying within
    // MAX_WINDOW_REGISTRY_ENDPOINTS per ring); exceeding the campaign cap fails closed.
    let mut ring_specs_exact = Vec::with_capacity(16);
    let mut ep_idx = 0usize;
    for r_idx in 0..16usize {
        let mut ring_waves = Vec::with_capacity(4);
        for _ in 0..4usize {
            let mut cohort = BTreeSet::new();
            for _ in 0..(MAX_ENDPOINTS_PER_CAMPAIGN / 64) {
                cohort.insert(format!("e{ep_idx:05}"));
                ep_idx += 1;
            }
            let digest = compute_cohort_digest(&cohort)?;
            ring_waves.push((cohort, digest));
        }
        ring_specs_exact.push(RingBuildSpec {
            template: mk_template(&format!("big-ring-{r_idx:02}")),
            wave_cohorts: ring_waves,
        });
    }
    let exact_ep_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-exact-endpoints"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: ring_specs_exact.clone(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    assert_eq!(
        exact_ep_camp.total_cohort_endpoints(),
        MAX_ENDPOINTS_PER_CAMPAIGN
    );

    let over_ep_cohort = BTreeSet::from([String::from("e-overflow")]);
    let over_ep_digest = compute_cohort_digest(&over_ep_cohort)?;
    let mut ring_specs_over = ring_specs_exact;
    ring_specs_over.push(RingBuildSpec {
        template: mk_template("overflow-ring"),
        wave_cohorts: vec![(over_ep_cohort, over_ep_digest)],
    });
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-over-endpoints"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: ring_specs_over,
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::CampaignBudgetExceeded {
            dimension: "endpoints",
            limit: MAX_ENDPOINTS_PER_CAMPAIGN,
            observed: MAX_ENDPOINTS_PER_CAMPAIGN + 1,
        })
    );
    Ok(())
}

#[test]
fn challenge_nonce_retention_is_bounded_fifo_and_old_receipts_remain_epoch_bound()
-> Result<(), PatchError> {
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-nonce-fifo"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let first_nonce = format!("a1b2c3d4e5f60718{:016x}", 1u64);
    let first_epoch = camp.pause(1_001, first_nonce.clone())?;
    assert_eq!(first_epoch, 2);
    assert_eq!(camp.retained_challenge_nonce_count(), 1);
    camp.activate()?;

    let total_cycles = MAX_RETAINED_CHALLENGE_NONCES + 5;
    for cycle in 2..=total_cycles {
        let nonce = format!("a1b2c3d4e5f60718{cycle:016x}");
        camp.pause(1_000 + i64::try_from(cycle).unwrap_or(0), nonce)?;
        assert!(camp.retained_challenge_nonce_count() <= MAX_RETAINED_CHALLENGE_NONCES);
        camp.activate()?;
    }
    assert_eq!(
        camp.retained_challenge_nonce_count(),
        MAX_RETAINED_CHALLENGE_NONCES
    );

    // A still-retained recent nonce is rejected as a replay.
    let recent_nonce = format!("a1b2c3d4e5f60718{total_cycles:016x}");
    assert_eq!(
        camp.pause(2_000, recent_nonce),
        Err(PatchError::ChallengeNonceReused)
    );

    // The oldest evicted nonce (from the initial pause epoch) can be re-issued on the latest
    // epoch, yet an old receipt signed for that earlier epoch with the same nonce is still
    // rejected by epoch binding.
    let latest_epoch = camp.pause(2_001, first_nonce.clone())?;
    assert!(latest_epoch > first_epoch);
    assert_eq!(
        camp.retained_challenge_nonce_count(),
        MAX_RETAINED_CHALLENGE_NONCES
    );

    let agent = principal("agent:ep-1")?;
    let old_receipt = verify_pause_receipt(PauseReceipt {
        tenant_id: tenant(),
        campaign_id: String::from("camp-nonce-fifo"),
        campaign_revision: 1,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        signer_id: agent.clone(),
        campaign_epoch: first_epoch,
        issued_at_secs: 1_002,
        nonce: first_nonce.clone(),
    })?;
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-1",
            expected_endpoint_signer: &agent,
            receipt: Some(&old_receipt),
            lease_expires_at_secs: 2_001,
            clock_uncertainty_secs: 60,
            now_secs: 2_010,
        }),
        Ok(EffectivePauseStatus::PendingDisconnectConfirmation)
    );

    let fresh_receipt = verify_pause_receipt(PauseReceipt {
        tenant_id: tenant(),
        campaign_id: String::from("camp-nonce-fifo"),
        campaign_revision: 1,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        signer_id: agent.clone(),
        campaign_epoch: latest_epoch,
        issued_at_secs: 2_005,
        nonce: first_nonce.clone(),
    })?;
    assert_eq!(
        camp.effective_pause_status(&PauseConfirmationInput {
            endpoint_id: "ep-1",
            expected_endpoint_signer: &agent,
            receipt: Some(&fresh_receipt),
            lease_expires_at_secs: 2_001,
            clock_uncertainty_secs: 60,
            now_secs: 2_010,
        }),
        Ok(EffectivePauseStatus::ConfirmedByReceipt)
    );

    // Re-using the active pause challenge nonce fails even after eviction window is full.
    camp.activate()?;
    assert_eq!(
        camp.pause(2_002, first_nonce),
        Err(PatchError::ChallengeNonceReused)
    );
    Ok(())
}

#[test]
fn cross_revision_active_exclusion_and_single_digest_per_revision_enforced()
-> Result<(), PatchError> {
    let mk_rev =
        |rev: u64, digest_byte: u8, eps: &[&str]| -> Result<CampaignRevision, PatchError> {
            let cd = Sha256Digest::from_bytes([digest_byte; 32]);
            let mut c = CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from("camp-cross-rev"),
                revision: rev,
                tenant_id: tenant(),
                catalog_snapshot_id: String::from("snap-1"),
                artifact_ids: BTreeSet::from([String::from("pkg-1")]),
                content_digest: cd,
                recovery_plan: valid_recovery_for_tenant_and_digest(tenant(), None, cd)?,
                ring_specs: vec![RingBuildSpec {
                    template: RingTemplate {
                        name: String::from("r0"),
                        gate_policy: gate_policy(),
                        default_window_revision_id: String::from("w1"),
                        default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                    },
                    wave_cohorts: vec![cohort_with_digest(eps)?],
                }],
                strict_stop: true,
                now_secs: 1_000,
            })?;
            c.activate()?;
            Ok(c)
        };

    let mut rev1 = mk_rev(1, 0x11, &["ep-1", "ep-2"])?;
    let mut rev1_conflicting = mk_rev(1, 0x22, &["ep-1", "ep-2"])?;
    let rev2 = mk_rev(2, 0x33, &["ep-1", "ep-2"])?;

    let mut ledger = EndpointExecutionLedger::new();
    ledger.admit_campaign(&rev1, 2)?;

    // Conflicting digest on the SAME (tenant, campaign_id, revision) fails closed across all entry points.
    assert_eq!(
        ledger.validate_campaign_capacity(&rev1_conflicting, 1),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-cross-rev"),
            campaign_revision: 1,
        })
    );
    assert_eq!(
        ledger.admit_campaign(&rev1_conflicting, 1),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-cross-rev"),
            campaign_revision: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1_conflicting,
            "ep-1",
            "k-conflict",
            rev1_conflicting.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-cross-rev"),
            campaign_revision: 1,
        })
    );
    rev1_conflicting.halt(1_050, String::from(NONCE_A))?;
    assert_eq!(
        ledger.prune_retired_campaign(&rev1_conflicting),
        Err(PatchError::ConflictingCampaignRevisionDigest {
            campaign_id: String::from("camp-cross-rev"),
            campaign_revision: 1,
        })
    );

    // Active non-terminal execution on rev1 blocks rev2 on the same endpoint, while a different
    // endpoint (ep-2) can still execute on rev2.
    test_record_delivery(
        &mut ledger,
        &rev1,
        "ep-1",
        "k-r1",
        rev1.epoch(),
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev2,
            "ep-1",
            "k-r2",
            rev2.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConcurrentEndpointExecution {
            endpoint_id: String::from("ep-1"),
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev2,
            "ep-2",
            "k-r2-ep2",
            rev2.epoch(),
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // Once rev1 finishes ep-1 terminally, rev2 can execute ep-1 sequentially.
    for st in [
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        test_record_delivery(&mut ledger, &rev1, "ep-1", "k-r1", rev1.epoch(), st)?;
    }
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev2,
            "ep-1",
            "k-r2",
            rev2.epoch(),
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // Pruning rev1 succeeds even while rev2 has active executions (since rev2 > rev1).
    rev1.halt_in_ledger(&mut ledger, 1_100, String::from(NONCE_B))?;
    assert_eq!(ledger.prune_retired_campaign(&rev1)?, 1);
    assert_eq!(
        ledger.retired_revision_high_water_mark(&tenant(), "camp-cross-rev"),
        Some(1)
    );
    // Attempting to restore HWM=2 fails because rev2 has active executions at revision 2.
    assert!(matches!(
        ledger.record_retired_revision_high_water_mark(tenant(), "camp-cross-rev", 2),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    Ok(())
}

#[test]
fn ledger_rollup_range_scan_isolates_adjacent_campaigns_revisions_and_waves()
-> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x99; 16]);
    let gp = GatePolicy {
        min_success_rate: RationalThreshold::new(1, 2)?,
        max_failure_rate: Some(RationalThreshold::new(1, 2)?),
        minimum_sample: 1,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal::new("sig", 600)],
    };
    let mk = |tid: TenantId,
              id: &str,
              rev: u64,
              waves: Vec<(&[&str],)>|
     -> Result<CampaignRevision, PatchError> {
        let mut wave_cohorts = Vec::new();
        for (eps,) in waves {
            wave_cohorts.push(cohort_with_digest(eps)?);
        }
        let mut c = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from(id),
            revision: rev,
            tenant_id: tid.clone(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery_for_tenant_and_digest(
                tid,
                None,
                default_content_digest(),
            )?,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gp.clone(),
                    default_window_revision_id: String::from("w1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts,
            }],
            strict_stop: true,
            now_secs: 1_000,
        })?;
        c.activate()?;
        Ok(c)
    };

    let mut target = mk(t1.clone(), "camp-b", 2, vec![(&["ep-1"],), (&["ep-2"],)])?;
    let adjacent_a = mk(t1.clone(), "camp-a", 2, vec![(&["ep-1", "ep-2"],)])?;
    let adjacent_c = mk(t1.clone(), "camp-c", 2, vec![(&["ep-1", "ep-2"],)])?;
    let adjacent_rev = mk(t1, "camp-b", 1, vec![(&["ep-1", "ep-2"],)])?;
    let other_tenant_camp = mk(t2, "camp-b", 2, vec![(&["ep-1", "ep-2"],)])?;

    let mut ledger = EndpointExecutionLedger::new();
    // Record failures in every adjacent namespace/campaign/revision; none may bleed into `target`.
    for (adj, ep, key) in [
        (&adjacent_a, "ep-1", "ka"),
        (&adjacent_c, "ep-1", "kc"),
        (&other_tenant_camp, "ep-1", "kt2"),
    ] {
        test_record_delivery(
            &mut ledger,
            adj,
            ep,
            key,
            adj.epoch(),
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            &mut ledger,
            adj,
            ep,
            key,
            adj.epoch(),
            EndpointExecutionState::FailedTerminal,
        )?;
    }
    // Adjacent earlier revision finishes ep-2 terminally (FailedTerminal) so target can run ep-1 & ep-2.
    test_record_delivery(
        &mut ledger,
        &adjacent_rev,
        "ep-2",
        "kr1",
        adjacent_rev.epoch(),
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &adjacent_rev,
        "ep-2",
        "kr1",
        adjacent_rev.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;

    // Succeed the opening cohort of `target` (ep-1), then advance to the follow-up cohort (ep-2).
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        test_record_delivery(&mut ledger, &target, "ep-1", "kt-w0", target.epoch(), st)?;
    }
    let signals = [HealthSignalObservation {
        signal_id: "sig",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let eval_w0_soak = target.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &signals,
        &BTreeMap::new(),
        "0102030405060708090a0b0c0d0e0f10",
    )?;
    assert!(matches!(
        eval_w0_soak.decision,
        GateDecision::Soaking { .. }
    ));
    let signals_1160 = [HealthSignalObservation {
        signal_id: "sig",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_160,
    }];
    let eval_w0_promote = target.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_160,
        &signals_1160,
        &BTreeMap::new(),
        "1112131415161718191a1b1c1d1e1f20",
    )?;
    assert!(matches!(
        eval_w0_promote.decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(target.rings()[0].active_wave_index(), 1);

    // The follow-up cohort starts with ep-2 offline -> InsufficientEvidence (no bleed from adjacent FailedTerminal entries).
    let mut offline_ep2 = BTreeMap::new();
    offline_ep2.insert(String::from("ep-2"), UnstartedEndpointStatus::Offline);
    let eval_w1_hold = target.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_200,
        &signals,
        &offline_ep2,
        "2122232425262728292a2b2c2d2e2f30",
    )?;
    assert!(matches!(
        eval_w1_hold.decision,
        GateDecision::InsufficientEvidence { .. }
    ));

    // Complete ep-2 in the follow-up cohort -> ring promotes and campaign completes.
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        test_record_delivery(&mut ledger, &target, "ep-2", "kt-w1", target.epoch(), st)?;
    }
    let signals_w1 = [HealthSignalObservation {
        signal_id: "sig",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_300,
    }];
    let eval_w1_soak = target.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_300,
        &signals_w1,
        &BTreeMap::new(),
        "3132333435363738393a3b3c3d3e3f40",
    )?;
    assert!(matches!(
        eval_w1_soak.decision,
        GateDecision::Soaking { .. }
    ));
    let signals_w1_done = [HealthSignalObservation {
        signal_id: "sig",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_360,
    }];
    let eval_w1_done = target.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_360,
        &signals_w1_done,
        &BTreeMap::new(),
        "4142434445464748494a4b4c4d4e4f50",
    )?;
    assert!(matches!(
        eval_w1_done.decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(target.state(), CampaignState::Completed);
    Ok(())
}

struct TestRetiredArchive {
    entries: std::sync::Mutex<BTreeMap<(TenantId, String), u64>>,
    fail_lookups: std::sync::atomic::AtomicBool,
}

impl TestRetiredArchive {
    fn new() -> Self {
        Self {
            entries: std::sync::Mutex::new(BTreeMap::new()),
            fail_lookups: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn insert(&self, tenant_id: TenantId, campaign_id: &str, hwm: u64) {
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
        self.fail_lookups
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
}

impl RetiredCampaignArchive for TestRetiredArchive {
    fn archived_high_water_mark(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        if self.fail_lookups.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "simulated archive outage",
            });
        }
        let guard = self
            .entries
            .lock()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "archive lock poisoned",
            })?;
        Ok(guard
            .get(&(tenant_id.clone(), campaign_id.to_owned()))
            .copied())
    }
}

#[test]
fn retired_campaign_fair_share_archive_reclaim_and_atomic_restore() -> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x66; 16]);

    // Fair-share bounds apply to both active entries AND retired markers.
    let fair = EndpointExecutionLedger::with_fair_share(100, 5)?;
    assert_eq!(fair.per_tenant_capacity_limit(), 20);
    assert_eq!(
        fair.per_tenant_retired_campaign_limit(),
        (DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL / 5)
            .clamp(1, DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT)
    );
    assert!(format!("{fair:?}").contains("retired_archive_configured: false"));

    // Explicit retired-campaign fair-share validation and bounds.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_fair_share(0, 2)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_retired_campaigns_global",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_fair_share(10, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_retired_campaign_fair_share(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );

    let archive = Arc::new(TestRetiredArchive::new());
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_fair_share(6, 3)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    assert_eq!(ledger.retired_campaign_limit(), 6);
    assert_eq!(ledger.per_tenant_retired_campaign_limit(), 2);
    assert!(format!("{ledger:?}").contains("retired_archive_configured: true"));

    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 3)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-b", 5)?;

    // Export produces deterministic sorted markers.
    let exported = ledger.export_retired_markers()?;
    assert_eq!(
        exported,
        RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-a"),
                    retired_high_water_mark: 3,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-b"),
                    retired_high_water_mark: 5,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }
    );

    // Two-phase reclaim fails closed without partial removal if ANY requested marker is missing
    // or stale in the durable archive.
    archive.insert(t1.clone(), "camp-a", 3);
    archive.insert(t1.clone(), "camp-b", 4); // behind in-memory 5
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("camp-a")),
            (t1.clone(), String::from("camp-b")),
        ]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "archived retired campaign high-water mark is missing or behind in-memory marker",
        })
    );
    // camp-a must NOT have been removed because camp-b failed verification.
    assert_eq!(ledger.retired_campaign_count(), 2);
    assert_eq!(
        ledger.retired_revision_high_water_mark(&t1, "camp-a"),
        Some(3)
    );

    // Archive outage during reclaim fails closed cleanly.
    archive.set_fail(true);
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-a"))]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive verification failed before reclaim",
        })
    );
    archive.set_fail(false);

    // Once archive catches up (exact match for camp-a, strictly higher for camp-b), reclaim succeeds
    // and non-existent keys are ignored safely.
    archive.insert(t1.clone(), "camp-b", 7);
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("camp-missing")),
            (t1.clone(), String::from("camp-a")),
            (t1.clone(), String::from("camp-b")),
        ])?,
        2
    );
    assert_eq!(ledger.retired_campaign_count(), 0);
    assert_eq!(ledger.reclaimed_watermark_count(), 2);
    assert_eq!(ledger.retired_revision_high_water_mark(&t1, "camp-a"), None);

    // Effective HWM combines in-memory and durable archive (taking max) and continues blocking
    // replays of reclaimed campaigns.
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a")?,
        Some(3)
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-b")?,
        Some(7)
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-none")?,
        None
    );

    let mut camp_a_rev3 = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-a"),
        revision: 3,
        tenant_id: t1.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_a_rev3.activate()?;
    assert_eq!(
        ledger.validate_campaign_capacity(&camp_a_rev3, 1),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-a"),
            presented_revision: 3,
            retired_high_water_mark: 3,
        })
    );
    // Archive outage fails closed on check_not_retired.
    archive.set_fail(true);
    assert_eq!(
        ledger.validate_campaign_capacity(&camp_a_rev3, 1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive lookup failed",
        })
    );
    archive.set_fail(false);

    // Combined in-memory + archive takes max(in_mem, archived).
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 10)?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a")?,
        Some(10)
    );

    // Atomic restore_retired_markers: invalid entry, zero revision, active conflict, per-tenant
    // quota overflow, and global cap overflow all fail with zero partial mutation.
    let mut restore_ledger = EndpointExecutionLedger::new().with_retired_campaign_limits(3, 2)?;
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-ok"),
                    retired_high_water_mark: 2,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("bad:id"),
                    retired_high_water_mark: 1,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 0);

    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-ok"),
                    retired_high_water_mark: 2,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-zero"),
                    retired_high_water_mark: 0,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidField { field: "revision" })
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 0);

    // Active execution at revision 3 blocks restoring HWM >= 3, but allows HWM = 2.
    test_record_delivery(
        &mut restore_ledger,
        &camp_a_rev3,
        "ep-1",
        "k-active",
        camp_a_rev3.epoch(),
        EndpointExecutionState::Queued,
    )?;
    assert!(matches!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-ok"),
                    retired_high_water_mark: 2,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-a"),
                    retired_high_water_mark: 3,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(restore_ledger.retired_campaign_count(), 0);

    // Coalescing duplicates + restoring HWM = 2 below active revision 3 succeeds.
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-a"),
                    retired_high_water_mark: 1,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-a"),
                    retired_high_water_mark: 2,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-b"),
                    retired_high_water_mark: 4,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        })?,
        2
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 2);
    assert_eq!(
        restore_ledger.retired_revision_high_water_mark(&t1, "camp-a"),
        Some(2)
    );
    // Raising an existing marker without adding a new key succeeds even at per-tenant cap.
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("camp-b"),
                retired_high_water_mark: 9,
            }],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        })?,
        1
    );
    assert_eq!(
        restore_ledger.retired_revision_high_water_mark(&t1, "camp-b"),
        Some(9)
    );
    // Per-tenant quota overflow fails atomically.
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t2.clone(),
                    campaign_id: String::from("camp-t2"),
                    retired_high_water_mark: 1,
                },
                RetiredCampaignMarker {
                    tenant_id: t1.clone(),
                    campaign_id: String::from("camp-c"),
                    retired_high_water_mark: 1,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 2);

    // Global cap overflow fails atomically.
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![
                RetiredCampaignMarker {
                    tenant_id: t2.clone(),
                    campaign_id: String::from("camp-t2-1"),
                    retired_high_water_mark: 1,
                },
                RetiredCampaignMarker {
                    tenant_id: t2.clone(),
                    campaign_id: String::from("camp-t2-2"),
                    retired_high_water_mark: 1,
                },
            ],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 2);

    // Restoring up to the exact global cap (3 == 3) succeeds.
    assert_eq!(
        restore_ledger.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: vec![RetiredCampaignMarker {
                tenant_id: t2,
                campaign_id: String::from("camp-t2-exact"),
                retired_high_water_mark: 1,
            }],
            reclaimed_watermarks: Vec::new(),
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        })?,
        1
    );
    assert_eq!(restore_ledger.retired_campaign_count(), 3);
    Ok(())
}

#[test]
fn active_hours_upper_boundary_fair_share_and_partial_reclaim_boundaries() -> Result<(), PatchError>
{
    let t1 = tenant();

    // Active-hours start_hour == 23 is the inclusive upper valid hour for overnight ranges.
    let policy = RebootDeadlinePolicy {
        active_hours: ActiveHoursWindow::Range {
            start_hour: 23,
            end_hour: 6,
        },
        max_user_deferrals: 0,
        deadline_utc_secs: 100_000,
        grace_period_secs: 1_000,
        expedite: false,
    };
    assert_eq!(
        evaluate_reboot_action(&policy, 10_000, 23, 0, false)?,
        RebootAction::WaitOutsideActiveHours
    );

    // Fair-share retired-campaign per-tenant cap divides the global default across tenants
    // and accepts the exact equality boundary min_concurrent_tenants == max_global.
    let fair = EndpointExecutionLedger::with_fair_share(128, 32)?;
    assert_eq!(fair.per_tenant_retired_campaign_limit(), 8_192);
    let exact = EndpointExecutionLedger::new().with_retired_campaign_fair_share(4, 4)?;
    assert_eq!(exact.per_tenant_retired_campaign_limit(), 1);

    // Partial reclaim of one out of two retired markers for a tenant retains the remaining
    // per-tenant count (1) rather than resetting the tenant counter to zero.
    let archive = Arc::new(TestRetiredArchive::new());
    let mut partial_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    partial_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-one", 1)?;
    partial_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-two", 1)?;
    archive.insert(t1.clone(), "camp-one", 1);
    assert_eq!(
        partial_ledger
            .reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-one"))])?,
        1
    );
    partial_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-three", 1)?;
    assert_eq!(
        partial_ledger.record_retired_revision_high_water_mark(t1, "camp-four", 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    Ok(())
}

#[test]
fn late_recovery_transition_preserves_newer_active_concurrency_lock() -> Result<(), PatchError> {
    let t = tenant();
    let make_campaign = |rev: u64| -> Result<CampaignRevision, PatchError> {
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-lock"),
            revision: rev,
            tenant_id: t.clone(),
            catalog_snapshot_id: String::from("snap-lock"),
            artifact_ids: BTreeSet::from([String::from("pkg-lock")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy(),
                    default_window_revision_id: String::from("w1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2"])?],
            }],
            strict_stop: true,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok(camp)
    };
    let camp_r1 = make_campaign(1)?;
    let camp_r2 = make_campaign(2)?;
    let mut ledger = EndpointExecutionLedger::new();

    // Same revision and content digest, different idempotency key: late recovery of the
    // failed earlier attempt must not release the active newer attempt's lock.
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-1",
        "key-old",
        camp_r1.epoch(),
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-1",
        "key-old",
        camp_r1.epoch(),
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-1",
        "key-old",
        camp_r1.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-1",
        "key-new",
        camp_r1.epoch(),
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_r1,
            "ep-1",
            "key-old",
            camp_r1.epoch(),
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_r1,
            "ep-1",
            "key-third",
            camp_r1.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConcurrentEndpointExecution { .. })
    ));

    // Different revision, identical content digest and idempotency key: late recovery on
    // revision 1 must not release revision 2's active concurrency lock on the same endpoint.
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-2",
        "key-shared",
        camp_r1.epoch(),
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-2",
        "key-shared",
        camp_r1.epoch(),
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r1,
        "ep-2",
        "key-shared",
        camp_r1.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp_r2,
        "ep-2",
        "key-shared",
        camp_r2.epoch(),
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_r1,
            "ep-2",
            "key-shared",
            camp_r1.epoch(),
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_r2,
            "ep-2",
            "key-conflict",
            camp_r2.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ConcurrentEndpointExecution { .. })
    ));
    Ok(())
}

#[test]
fn retired_archive_reclaim_enforces_single_authority_continuity_and_bounded_watermarks()
-> Result<(), PatchError> {
    let t1 = tenant();

    // 1. Reclaim fails closed when no retired archive is configured on the ledger.
    let mut unconfigured = EndpointExecutionLedger::new();
    unconfigured.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 4)?;
    assert_eq!(
        unconfigured.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-a"))]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "no durable retired campaign archive configured",
        })
    );
    assert_eq!(unconfigured.retired_campaign_count(), 1);
    assert_eq!(unconfigured.reclaimed_watermark_count(), 0);

    // 2. Zero reclaimed-watermark limit is rejected.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_limit(0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_global",
        })
    );

    // 3. Configure archive + tight single-tenant reclaimed-watermark cap of 2.
    let archive = Arc::new(TestRetiredArchive::new());
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(6, 6)?
        .with_reclaimed_watermark_limits(2, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 5)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-b", 3)?;
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-c", 2)?;
    archive.insert(t1.clone(), "camp-a", 7);
    archive.insert(t1.clone(), "camp-b", 3);
    archive.insert(t1.clone(), "camp-c", 2);

    // Duplicate keys in a single reclaim slice count as one reclaimed-watermark slot and succeed
    // at exact capacity (2 == 2).
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("camp-a")),
            (t1.clone(), String::from("camp-a")),
            (t1.clone(), String::from("camp-b")),
        ])?,
        2
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 2);
    assert!(format!("{ledger:?}").contains("reclaimed_watermarks_len: 2"));

    // Reclaiming a third distinct key exceeds both per-tenant and global caps atomically.
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-c"))]),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(ledger.retired_campaign_count(), 1);
    assert_eq!(ledger.reclaimed_watermark_count(), 2);

    // Lowering the reclaimed-watermark limit below current count fails; exact equality passes.
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_reclaimed_watermark_limits(1, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_global",
        })
    );
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_reclaimed_watermark_limits(2, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_per_tenant",
        })
    );
    let exact_limit_ledger = ledger
        .try_clone_for_test()?
        .with_reclaimed_watermark_limits(2, 2)?;
    assert_eq!(exact_limit_ledger.reclaimed_watermark_count(), 2);

    // Re-recording an existing reclaimed key with a lower in-memory revision (5 < floor 7)
    // still requires the archive to hold at least the prior reclaimed floor (7) on reclaim,
    // and succeeds without consuming a new slot when the archive holds >= 7.
    ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-a", 5)?;
    archive.insert(t1.clone(), "camp-a", 6);
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-a"))]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "archived retired campaign high-water mark is missing or behind in-memory marker",
        })
    );
    archive.insert(t1.clone(), "camp-a", 7);
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-a"))])?,
        1
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 2);

    // 4. Archive regression or key loss after reclaim fails closed on effective HWM and
    // campaign capacity checks.
    let mut camp_a_rev4 = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-a"),
        revision: 4,
        tenant_id: t1.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_a_rev4.activate()?;

    // Regressing archived HWM from 7 to 6 fails closed.
    archive.insert(t1.clone(), "camp-a", 6);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    assert_eq!(
        ledger.validate_campaign_capacity(&camp_a_rev4, 1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    // Deleting the archived key completely also fails closed.
    archive.remove(&t1, "camp-a");
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    // Restoring archived HWM >= 7 restores normal enforcement.
    archive.insert(t1.clone(), "camp-a", 7);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a")?,
        Some(7)
    );

    // 5. Replacing the archive via set_retired_campaign_archive / with_retired_campaign_archive
    // fails closed without mutating self.retired_archive on outage, missing key, or lower HWM,
    // and succeeds when continuity holds (exact equality and strictly greater), advancing the
    // confirmed continuity floor on strictly greater watermarks.
    let failing_replacement = Arc::new(TestRetiredArchive::new());
    failing_replacement.set_fail(true);
    assert_eq!(
        ledger.set_retired_campaign_archive(
            Arc::clone(&failing_replacement) as Arc<dyn RetiredCampaignArchive>,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "replacement retired campaign archive verification failed",
        })
    );

    let missing_key_replacement = Arc::new(TestRetiredArchive::new());
    missing_key_replacement.insert(t1.clone(), "camp-a", 7);
    assert_eq!(
        ledger.set_retired_campaign_archive(
            Arc::clone(&missing_key_replacement) as Arc<dyn RetiredCampaignArchive>,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "replacement retired campaign archive lacks continuity for reclaimed high-water marks",
        })
    );

    let regressed_replacement = Arc::new(TestRetiredArchive::new());
    regressed_replacement.insert(t1.clone(), "camp-a", 7);
    regressed_replacement.insert(t1.clone(), "camp-b", 2); // below floor 3
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_retired_campaign_archive(
                Arc::clone(&regressed_replacement) as Arc<dyn RetiredCampaignArchive>,
            )
            .err(),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "replacement retired campaign archive lacks continuity for reclaimed high-water marks",
        })
    );
    // Existing archive remains intact and operational after failed swaps.
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-b")?,
        Some(3)
    );

    let valid_replacement = Arc::new(TestRetiredArchive::new());
    valid_replacement.insert(t1.clone(), "camp-a", 7); // exact floor
    valid_replacement.insert(t1.clone(), "camp-b", 9); // strictly higher
    ledger.set_retired_campaign_archive(
        Arc::clone(&valid_replacement) as Arc<dyn RetiredCampaignArchive>
    )?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-a")?,
        Some(7)
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-b")?,
        Some(9)
    );
    // Confirmed floor for camp-b advanced to 9 on swap, so regressing to 8 fails closed.
    valid_replacement.insert(t1.clone(), "camp-b", 8);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-b"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    Ok(())
}

#[test]
fn domain_separated_digests_match_registered_tags_and_diverge_from_raw_sha256()
-> Result<(), PatchError> {
    use munio_contracts::digest::{
        DOMAIN_PATCH_COHORT_SHA256_TAG, DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
        DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG,
    };
    use munio_crypto::digest::try_sha256_domain;

    let cohort = BTreeSet::from([String::from("ep-1"), String::from("ep-2")]);
    let mut cohort_root = BTreeMap::new();
    cohort_root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.cohort.v1")),
    );
    cohort_root.insert(
        String::from("endpoints"),
        JsonValue::Array(vec![
            JsonValue::String(String::from("ep-1")),
            JsonValue::String(String::from("ep-2")),
        ]),
    );
    let cohort_canonical = JsonValue::Object(cohort_root).to_canonical_string()?;
    assert_eq!(
        compute_cohort_digest(&cohort)?,
        try_sha256_domain(DOMAIN_PATCH_COHORT_SHA256_TAG, cohort_canonical.as_bytes())?
    );
    assert_ne!(
        compute_cohort_digest(&cohort)?,
        try_sha256(cohort_canonical.as_bytes())?
    );

    let tz_rules = PinnedTimezoneRules {
        timezone_id: String::from("Europe/Paris"),
        timezone_rules_digest: Sha256Digest::from_bytes([0u8; 32]),
        base_offset_secs: 3_600,
        transitions: vec![TzTransition {
            utc_epoch_secs: 10_000,
            offset_before_secs: 3_600,
            offset_after_secs: 7_200,
        }],
    };
    let tz_digest = compute_pinned_timezone_rules_digest(&tz_rules)?;
    let mut tr_obj = BTreeMap::new();
    tr_obj.insert(
        String::from("utc_epoch_secs"),
        JsonValue::String(String::from("10000")),
    );
    tr_obj.insert(String::from("offset_before_secs"), JsonValue::Int(3_600));
    tr_obj.insert(String::from("offset_after_secs"), JsonValue::Int(7_200));
    let mut tz_root = BTreeMap::new();
    tz_root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.pinned-timezone-rules.v1")),
    );
    tz_root.insert(
        String::from("timezone_id"),
        JsonValue::String(String::from("Europe/Paris")),
    );
    tz_root.insert(String::from("base_offset_secs"), JsonValue::Int(3_600));
    tz_root.insert(
        String::from("transitions"),
        JsonValue::Array(vec![JsonValue::Object(tr_obj)]),
    );
    let tz_canonical = JsonValue::Object(tz_root).to_canonical_string()?;
    assert_eq!(
        tz_digest,
        try_sha256_domain(
            DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
            tz_canonical.as_bytes()
        )?
    );
    assert_ne!(tz_digest, try_sha256(tz_canonical.as_bytes())?);

    let registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-domain-sep"),
        windows: Vec::new(),
        endpoint_scope_memberships: BTreeMap::new(),
        pinned_timezone_digests: BTreeMap::from([(String::from("Europe/Paris"), tz_digest)]),
    };
    let reg_digest = compute_window_registry_digest(&registry)?;
    let mut reg_root = BTreeMap::new();
    reg_root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.window-registry.v1")),
    );
    reg_root.insert(
        String::from("tenant_id"),
        JsonValue::String(registry.tenant_id.as_str().to_owned()),
    );
    reg_root.insert(
        String::from("window_revision_id"),
        JsonValue::String(String::from("win-domain-sep")),
    );
    reg_root.insert(String::from("windows"), JsonValue::Array(Vec::new()));
    reg_root.insert(
        String::from("endpoint_scope_memberships"),
        JsonValue::Object(BTreeMap::new()),
    );
    reg_root.insert(
        String::from("pinned_timezone_digests"),
        JsonValue::Object(BTreeMap::from([(
            String::from("Europe/Paris"),
            JsonValue::String(tz_digest.to_hex()),
        )])),
    );
    let reg_canonical = JsonValue::Object(reg_root).to_canonical_string()?;
    assert_eq!(
        reg_digest,
        try_sha256_domain(
            DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG,
            reg_canonical.as_bytes()
        )?
    );
    assert_ne!(reg_digest, try_sha256(reg_canonical.as_bytes())?);
    Ok(())
}

#[test]
fn stale_pre_halt_and_pre_pause_clones_blocked_by_ledger_authority() -> Result<(), PatchError> {
    let t = tenant();
    let make_camp =
        |id: &str, rev: u64, endpoints: &[&str]| -> Result<CampaignRevision, PatchError> {
            let mut camp = CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from(id),
                revision: rev,
                tenant_id: t.clone(),
                catalog_snapshot_id: String::from("snap-auth"),
                artifact_ids: BTreeSet::from([String::from("pkg-auth")]),
                content_digest: default_content_digest(),
                recovery_plan: valid_recovery(None)?,
                ring_specs: vec![RingBuildSpec {
                    template: RingTemplate {
                        name: String::from("r0"),
                        gate_policy: gate_policy(),
                        default_window_revision_id: String::from("w1"),
                        default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                    },
                    wave_cohorts: vec![cohort_with_digest(endpoints)?],
                }],
                strict_stop: true,
                now_secs: 1_000,
            })?;
            camp.activate()?;
            Ok(camp)
        };

    // 1. Gate-triggered halt (direct GateDecision::Halted) publishes terminal halt into ledger
    // so a pre-halt clone cannot queue, dispatch, renew, admit, or re-evaluate gates, while
    // post-dispatch terminal outcomes remain allowed so pruning can complete.
    let mut camp = make_camp("camp-gate-halt", 1, &["ep-1", "ep-2", "ep-3"])?;
    let stale_pre_halt = camp.clone();
    let mut ledger = EndpointExecutionLedger::new();
    ledger.admit_campaign(&camp, 2)?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-1",
        "k1",
        camp.epoch(),
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-1",
        "k1",
        camp.epoch(),
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-1",
        "k1",
        camp.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "k2",
        camp.epoch(),
        EndpointExecutionState::Queued,
    )?;
    let signals = [HealthSignalObservation {
        signal_id: "sig-ok",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 2_000,
    }];
    let eval = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        2_000,
        &signals,
        &BTreeMap::new(),
        "halt-gate-nonce-0123456789abcdef",
    )?;
    assert!(matches!(eval.decision, GateDecision::Halted { .. }));
    assert_eq!(camp.state(), CampaignState::Halted);
    assert_eq!(camp.epoch(), 2);

    // Pre-halt clone (still Active at epoch 1) is blocked across all forward & admission paths.
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_halt,
            "ep-3",
            "k3",
            stale_pre_halt.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_halt,
            "ep-2",
            "k2",
            stale_pre_halt.epoch(),
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_halt,
            "ep-2",
            "k2",
            stale_pre_halt.epoch(),
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        ledger.validate_campaign_capacity(&stale_pre_halt, 1),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        ledger.admit_campaign(&stale_pre_halt, 1),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    let mut stale_eval = stale_pre_halt.clone();
    assert!(matches!(
        stale_eval.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            2_010,
            &signals,
            &BTreeMap::new(),
            "stale-eval-nonce-0123456789abcdef",
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert!(matches!(
        stale_eval.pause_in_ledger(
            &mut ledger,
            2_010,
            String::from("stale-pause-nonce-0123456789abcd"),
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // Syncing a stale clone never downgrades ledger authority.
    ledger.sync_campaign_authority(&stale_pre_halt)?;
    assert!(matches!(
        ledger.validate_campaign_capacity(&stale_pre_halt, 1),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // Post-dispatch outcome on already-started ep-2 still succeeds at epoch 2, allowing prune.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-2",
            "k2",
            camp.epoch(),
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Transitioned
    );
    // Compacting and transitioning tombstone FailedTerminal -> RecoveredAfterFailure also works.
    assert_eq!(ledger.compact_terminal_records_for_tenant(&t), 2);
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-1",
            "k1",
            camp.epoch(),
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(ledger.prune_retired_campaign(&camp)?, 2);

    // 2. pause_in_ledger blocks stale pre-pause clone at both old and new epochs, while
    // the resumed authoritative campaign at epoch 2 continues normally.
    let mut camp_p = make_camp("camp-pause-auth", 1, &["ep-1", "ep-2"])?;
    let stale_pre_pause = camp_p.clone();
    test_record_delivery(
        &mut ledger,
        &camp_p,
        "ep-1",
        "kp1",
        camp_p.epoch(),
        EndpointExecutionState::Queued,
    )?;
    let paused_epoch = camp_p.pause_in_ledger(
        &mut ledger,
        3_000,
        String::from("pause-auth-nonce-0123456789abcdef"),
    )?;
    assert_eq!(paused_epoch, 2);
    // Stale clone at epoch 1 is rejected with StaleCampaignEpoch on forward dispatch & admission.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_pause,
            "ep-2",
            "kp2",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_pause,
            "ep-1",
            "kp1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_pause,
            "ep-1",
            "kp1",
            1,
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    // Presenting epoch 2 with stale clone (whose own epoch is 1) fails stale-epoch check.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_pause,
            "ep-2",
            "kp2",
            2,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        ledger.validate_campaign_capacity(&stale_pre_pause, 1),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    let mut stale_pause_clone = stale_pre_pause.clone();
    assert_eq!(
        stale_pause_clone.pause_in_ledger(
            &mut ledger,
            3_005,
            String::from("stale-pause-two-0123456789abcdef"),
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    assert_eq!(
        stale_pause_clone.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            3_005,
            &signals,
            &BTreeMap::new(),
            "stale-gate-two-0123456789abcdef0",
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 2,
            presented_epoch: 1,
        })
    );
    // Resuming the authoritative campaign at epoch 2 succeeds and allows forward dispatch.
    camp_p.activate_in_ledger(&mut ledger)?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp_p,
            "ep-2",
            "kp2",
            2,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // 3. halt_in_ledger and EpochExhausted both publish terminal halt into ledger.
    let stale_before_manual_halt = camp_p.clone();
    let halted_epoch = camp_p.halt_in_ledger(
        &mut ledger,
        3_100,
        String::from("manual-halt-nonce-0123456789abcd"),
    )?;
    assert_eq!(halted_epoch, 3);
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_before_manual_halt,
            "ep-1",
            "kp1",
            2,
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    let mut camp_max = make_camp("camp-max-epoch", 1, &["ep-1"])?;
    camp_max.epoch = u64::MAX;
    let stale_max = camp_max.clone();
    assert_eq!(
        camp_max.halt_in_ledger(
            &mut ledger,
            3_200,
            String::from("max-epoch-halt-0123456789abcdef0"),
        ),
        Err(PatchError::EpochExhausted)
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_max,
            "ep-1",
            "km1",
            u64::MAX,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    let mut camp_max_pause = make_camp("camp-max-pause", 1, &["ep-1"])?;
    camp_max_pause.epoch = u64::MAX;
    let stale_max_pause = camp_max_pause.clone();
    assert_eq!(
        camp_max_pause.pause_in_ledger(
            &mut ledger,
            3_210,
            String::from("max-epoch-pause-0123456789abcdef"),
        ),
        Err(PatchError::EpochExhausted)
    );
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &stale_max_pause,
            "ep-1",
            "kmp1",
            u64::MAX,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // 4. sync_campaign_authority respects capacity bound for unseen campaigns.
    let mut tiny_ledger = EndpointExecutionLedger::with_capacity_limits(1, 1)?
        .with_campaign_authority_limits(1, 1)?
        .with_retired_campaign_limits(1, 1)?;
    let c1 = make_camp("camp-cap-1", 1, &["ep-1"])?;
    let c2 = make_camp("camp-cap-2", 1, &["ep-1"])?;
    tiny_ledger.sync_campaign_authority(&c1)?;
    // Re-syncing an existing campaign succeeds at cap.
    tiny_ledger.sync_campaign_authority(&c1)?;
    assert_eq!(
        tiny_ledger.sync_campaign_authority(&c2),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    Ok(())
}

#[test]
fn reclaimed_watermark_per_tenant_isolation_fair_share_and_restart_persistence()
-> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x77; 16]);

    // 1. Every constructor derives retired-campaign AND reclaimed-watermark per-tenant limits
    // from the active tenant ratio (including upper/lower clamping boundaries).
    let def = EndpointExecutionLedger::new();
    assert_eq!(
        def.per_tenant_retired_campaign_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT
    );
    assert_eq!(
        def.per_tenant_reclaimed_watermark_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT
    );
    assert_eq!(
        def.reclaimed_watermark_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL
    );

    let scaled_100 = EndpointExecutionLedger::with_capacity_limits(1_000, 10)?;
    assert_eq!(scaled_100.per_tenant_retired_campaign_limit(), 2_621);
    assert_eq!(scaled_100.per_tenant_reclaimed_watermark_limit(), 2_621);

    let scaled_clamp_low = EndpointExecutionLedger::with_capacity_limits(300_000, 1)?;
    assert_eq!(scaled_clamp_low.per_tenant_retired_campaign_limit(), 1);
    assert_eq!(scaled_clamp_low.per_tenant_reclaimed_watermark_limit(), 1);

    let scaled_clamp_high = EndpointExecutionLedger::with_capacity_limits(100, 50)?;
    assert_eq!(
        scaled_clamp_high.per_tenant_retired_campaign_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT
    );
    assert_eq!(
        scaled_clamp_high.per_tenant_reclaimed_watermark_limit(),
        DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT
    );

    let single_arg_large = EndpointExecutionLedger::with_capacity_limit(100_000)?;
    // per_tenant = 4_096, implied_tenants = 100_000 / 4_096 = 24 -> 262_144 / 24 = 10_922.
    assert_eq!(single_arg_large.per_tenant_retired_campaign_limit(), 10_922);
    assert_eq!(
        single_arg_large.per_tenant_reclaimed_watermark_limit(),
        10_922
    );

    let fair_32 = EndpointExecutionLedger::with_fair_share(128, 32)?;
    assert_eq!(fair_32.per_tenant_retired_campaign_limit(), 8_192);
    assert_eq!(fair_32.per_tenant_reclaimed_watermark_limit(), 8_192);

    // Explicit reclaimed-watermark limit / fair-share validation errors.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_limits(4, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_per_tenant",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_limits(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_per_tenant",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_fair_share(0, 2)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_reclaimed_watermarks_global",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_fair_share(4, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_fair_share(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    let two_tenant_default = EndpointExecutionLedger::new().with_reclaimed_watermark_limit(6)?;
    assert_eq!(two_tenant_default.reclaimed_watermark_limit(), 6);
    assert_eq!(two_tenant_default.per_tenant_reclaimed_watermark_limit(), 3);

    // 2. Two-tenant reclaimed-watermark isolation: tenant 1 filling its per-tenant quota
    // cannot starve tenant 2 from reclaiming or pruning.
    let archive = Arc::new(TestRetiredArchive::new());
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_fair_share(6, 2)?
        .with_reclaimed_watermark_fair_share(4, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    assert_eq!(ledger.reclaimed_watermark_limit(), 4);
    assert_eq!(ledger.per_tenant_reclaimed_watermark_limit(), 2);

    for name in ["t1-a", "t1-b", "t1-c"] {
        ledger.record_retired_revision_high_water_mark(t1.clone(), name, 2)?;
        archive.insert(t1.clone(), name, 2);
    }
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("t1-a")),
            (t1.clone(), String::from("t1-b")),
        ])?,
        2
    );
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 2);
    // Tenant 1 hits its per-tenant reclaimed-watermark cap atomically.
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from("t1-c"))]),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(
        ledger.retired_revision_high_water_mark(&t1, "t1-c"),
        Some(2)
    );
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 2);

    // Tenant 2 is completely unaffected and can record + reclaim up to its own full quota.
    for name in ["t2-a", "t2-b"] {
        ledger.record_retired_revision_high_water_mark(t2.clone(), name, 4)?;
        archive.insert(t2.clone(), name, 5);
    }
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[
            (t2.clone(), String::from("t2-a")),
            (t2.clone(), String::from("t2-b")),
        ])?,
        2
    );
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t2), 2);
    assert_eq!(ledger.reclaimed_watermark_count(), 4);

    // Global cap check across tenants when per-tenant cap still has room (global=3, per_tenant=2).
    let mut tight_global = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(6, 3)?
        .with_reclaimed_watermark_limits(3, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    for (tenant_id, name) in [
        (t1.clone(), "t1-a"),
        (t1.clone(), "t1-b"),
        (t2.clone(), "t2-a"),
        (t2.clone(), "t2-b"),
    ] {
        tight_global.record_retired_revision_high_water_mark(tenant_id, name, 2)?;
    }
    assert_eq!(
        tight_global.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("t1-a")),
            (t1.clone(), String::from("t1-b")),
            (t2.clone(), String::from("t2-a")),
        ])?,
        3
    );
    assert_eq!(
        tight_global.reclaim_archived_retired_markers(&[(t2.clone(), String::from("t2-b"))]),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );

    // 3. Export + restart restore preserves BOTH in-memory markers and reclaimed-watermark
    // continuity floors so archive regression is still caught after process restart.
    let snapshot = ledger.export_retired_markers()?;
    assert_eq!(snapshot.retired_markers.len(), 1);
    assert_eq!(snapshot.reclaimed_watermarks.len(), 4);

    // 3a. Restore BEFORE attaching archive -> attaching regressed archive fails closed;
    // attaching intact archive succeeds and subsequently detects regression.
    let mut restarted_a = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(6, 3)?
        .with_reclaimed_watermark_limits(4, 2)?;
    assert_eq!(restarted_a.restore_retired_markers(&snapshot)?, 5);
    assert_eq!(restarted_a.retired_campaign_count(), 1);
    assert_eq!(restarted_a.reclaimed_watermark_count(), 4);
    assert_eq!(restarted_a.tenant_reclaimed_watermark_count(&t1), 2);
    assert_eq!(restarted_a.tenant_reclaimed_watermark_count(&t2), 2);
    // Without archive attached, reclaimed key lookup fails closed.
    assert!(matches!(
        restarted_a.effective_retired_revision_high_water_mark(&t2, "t2-a"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    let regressed_archive = Arc::new(TestRetiredArchive::new());
    regressed_archive.insert(t1.clone(), "t1-a", 2);
    regressed_archive.insert(t1.clone(), "t1-b", 2);
    regressed_archive.insert(t2.clone(), "t2-a", 4); // regressed below floor 5
    regressed_archive.insert(t2.clone(), "t2-b", 5);
    assert!(matches!(
        restarted_a.set_retired_campaign_archive(
            Arc::clone(&regressed_archive) as Arc<dyn RetiredCampaignArchive>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    restarted_a
        .set_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    assert_eq!(
        restarted_a.effective_retired_revision_high_water_mark(&t2, "t2-a")?,
        Some(5)
    );
    // Post-restart archive regression is still detected!
    archive.insert(t2.clone(), "t2-a", 4);
    assert!(matches!(
        restarted_a.effective_retired_revision_high_water_mark(&t2, "t2-a"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    archive.insert(t2.clone(), "t2-a", 5);

    // 3b. Restore AFTER attaching archive validates continuity atomically and rejects
    // outage, regression, invalid fields, active conflicts, and per-tenant/global overflows.
    let mut restarted_b = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(6, 3)?
        .with_reclaimed_watermark_limits(3, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    // Global reclaimed overflow fails atomically (4 > 3).
    assert_eq!(
        restarted_b.restore_retired_markers(&snapshot),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );
    assert_eq!(restarted_b.retired_campaign_count(), 0);
    assert_eq!(restarted_b.reclaimed_watermark_count(), 0);

    // Per-tenant reclaimed overflow fails atomically (3 > 2).
    let per_tenant_overflow = RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: vec![
            RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("t1-a"),
                retired_high_water_mark: 2,
            },
            RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("t1-b"),
                retired_high_water_mark: 2,
            },
            RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("t1-c"),
                retired_high_water_mark: 2,
            },
        ],
        durable_floor_anchor_checkpoints: BTreeMap::new(),
    };
    assert_eq!(
        restarted_b.restore_retired_markers(&per_tenant_overflow),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(restarted_b.reclaimed_watermark_count(), 0);

    // Archive outage and regression during restore fail closed atomically.
    let valid_subset = RetiredMarkersSnapshot {
        retired_markers: snapshot.retired_markers.clone(),
        reclaimed_watermarks: vec![
            RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("t1-a"),
                retired_high_water_mark: 2,
            },
            RetiredCampaignMarker {
                tenant_id: t2.clone(),
                campaign_id: String::from("t2-a"),
                retired_high_water_mark: 5,
            },
        ],
        durable_floor_anchor_checkpoints: BTreeMap::new(),
    };
    archive.set_fail(true);
    assert_eq!(
        restarted_b.restore_retired_markers(&valid_subset),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive verification failed during restore",
        })
    );
    archive.set_fail(false);
    archive.insert(t2.clone(), "t2-a", 4);
    assert_eq!(
        restarted_b.restore_retired_markers(&valid_subset),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "configured retired campaign archive lacks continuity for restored reclaimed high-water marks",
        })
    );
    archive.insert(t2.clone(), "t2-a", 6); // archive ahead of snapshot floor 5
    assert_eq!(restarted_b.restore_retired_markers(&valid_subset)?, 3);
    // Re-restoring an existing reclaimed key raises without consuming a new slot.
    assert_eq!(restarted_b.restore_retired_markers(&valid_subset)?, 3);
    assert_eq!(restarted_b.reclaimed_watermark_count(), 2);

    // Invalid reclaimed campaign_id / zero revision / active execution conflict rejected.
    assert_eq!(
        restarted_b.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: Vec::new(),
            reclaimed_watermarks: vec![RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("bad:reclaimed"),
                retired_high_water_mark: 1,
            }],
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(
        restarted_b.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: Vec::new(),
            reclaimed_watermarks: vec![RetiredCampaignMarker {
                tenant_id: t1.clone(),
                campaign_id: String::from("t1-zero"),
                retired_high_water_mark: 0,
            }],
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidField { field: "revision" })
    );
    let mut active_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("t1-active"),
        revision: 2,
        tenant_id: t1.clone(),
        catalog_snapshot_id: String::from("snap-a"),
        artifact_ids: BTreeSet::from([String::from("pkg-a")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    active_camp.activate()?;
    test_record_delivery(
        &mut restarted_b,
        &active_camp,
        "ep-1",
        "k-act",
        active_camp.epoch(),
        EndpointExecutionState::Queued,
    )?;
    assert!(matches!(
        restarted_b.restore_retired_markers(&RetiredMarkersSnapshot {
            retired_markers: Vec::new(),
            reclaimed_watermarks: vec![RetiredCampaignMarker {
                tenant_id: t1,
                campaign_id: String::from("t1-active"),
                retired_high_water_mark: 2,
            }],
            durable_floor_anchor_checkpoints: BTreeMap::new(),
        }),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    Ok(())
}

#[test]
fn health_signal_limit_and_uniqueness_enforced_in_campaign_gate() -> Result<(), PatchError> {
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp = build_active_campaign_with_params(
        "camp-gate-sig",
        1,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;

    let ids: Vec<String> = (0..=MAX_HEALTH_SIGNALS)
        .map(|i| format!("signal-{i:03}"))
        .collect();
    let exact_limit: Vec<HealthSignalObservation<'_>> = ids[..MAX_HEALTH_SIGNALS]
        .iter()
        .map(|id| HealthSignalObservation {
            signal_id: id.as_str(),
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        })
        .collect();
    let _ = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &exact_limit,
        &BTreeMap::new(),
        NONCE_A,
    )?;

    let over_limit: Vec<HealthSignalObservation<'_>> = ids
        .iter()
        .map(|id| HealthSignalObservation {
            signal_id: id.as_str(),
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        })
        .collect();
    assert_eq!(
        camp.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_010,
            &over_limit,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );

    let dup = [
        HealthSignalObservation {
            signal_id: "sig-dup",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
        HealthSignalObservation {
            signal_id: "sig-dup",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        },
    ];
    assert_eq!(
        camp.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_010,
            &dup,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );
    let padded = [HealthSignalObservation {
        signal_id: " sig-pad",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    assert_eq!(
        camp.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_010,
            &padded,
            &BTreeMap::new(),
            NONCE_B,
        ),
        Err(PatchError::Gate(GateError::InvalidHealthSignals))
    );
    Ok(())
}

#[test]
fn reclaimed_watermark_fair_share_enforces_exact_tenant_boundary() -> Result<(), PatchError> {
    let exact = EndpointExecutionLedger::default().with_reclaimed_watermark_fair_share(4, 4)?;
    assert_eq!(exact.max_reclaimed_watermarks_global, 4);
    assert_eq!(exact.max_reclaimed_watermarks_per_tenant, 1);

    assert_eq!(
        EndpointExecutionLedger::default()
            .with_reclaimed_watermark_fair_share(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::default()
            .with_reclaimed_watermark_fair_share(4, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    Ok(())
}

#[test]
fn campaign_authority_capacity_enforced_atomically_across_all_entry_points()
-> Result<(), PatchError> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x62; 16]);
    let t3 = TenantId::from_bytes([0x63; 16]);

    // Constructor fair-share derivation and limit builder validation.
    let def = EndpointExecutionLedger::new();
    assert_eq!(
        def.campaign_authority_limit(),
        DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL
    );
    assert_eq!(
        def.per_tenant_campaign_authority_limit(),
        DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT
    );
    let fair_32 = EndpointExecutionLedger::with_fair_share(128, 32)?;
    assert_eq!(fair_32.per_tenant_campaign_authority_limit(), 8_192);
    let exact_fs = EndpointExecutionLedger::new().with_campaign_authority_fair_share(4, 4)?;
    assert_eq!(exact_fs.campaign_authority_limit(), 4);
    assert_eq!(exact_fs.per_tenant_campaign_authority_limit(), 1);
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_limits(0, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_global",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_limits(4, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_per_tenant",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_limits(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_per_tenant",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_fair_share(0, 2)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_global",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_fair_share(4, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_campaign_authority_fair_share(4, 5)
            .err(),
        Some(PatchError::InvalidField {
            field: "min_concurrent_tenants",
        })
    );

    let mk = |tid: &TenantId, id: &str| -> Result<CampaignRevision, PatchError> {
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: id.to_owned(),
            revision: 1,
            tenant_id: tid.clone(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery_for_tenant_and_digest(
                tid.clone(),
                None,
                default_content_digest(),
            )?,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy(),
                    default_window_revision_id: String::from("w1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xaa; 32]),
                },
                wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
            }],
            strict_stop: true,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok(camp)
    };

    // Two-tenant fair-share authority budget: global = 2, per_tenant = 1.
    let mut ledger = EndpointExecutionLedger::with_capacity_limits(64, 32)?
        .with_campaign_authority_limits(2, 1)?;
    let mut t1_c1 = mk(&t1, "t1-c1")?;
    let mut t1_c2 = mk(&t1, "t1-c2")?;
    let t2_c1 = mk(&t2, "t2-c1")?;
    let mut t3_c1 = mk(&t3, "t3-c1")?;

    // Fill tenant 1's single authority slot.
    ledger.sync_campaign_authority(&t1_c1)?;
    assert_eq!(ledger.campaign_authority_count(), 1);
    assert_eq!(ledger.tenant_campaign_authority_count(&t1), 1);
    // Shrinking below current counts fails closed.
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_campaign_authority_limits(2, 0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_per_tenant",
        })
    );

    // Unseen tenant-1 campaign exceeds per-tenant quota atomically across every entry point.
    let nonce_p = String::from("auth-cap-pause-0123456789abcdef12");
    let nonce_h = String::from("auth-cap-halt-0123456789abcdef012");
    let nonce_g = "auth-cap-gate-0123456789abcdef012";
    let sigs = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_500,
    }];
    let expected_tenant_err = PatchError::TenantExecutionLedgerQuotaExceeded {
        max_entries_per_tenant: 1,
    };
    assert_eq!(
        ledger.sync_campaign_authority(&t1_c2),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(
        t1_c2.pause_in_ledger(&mut ledger, 1_500, nonce_p.clone()),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(t1_c2.state(), CampaignState::Active);
    assert_eq!(t1_c2.epoch(), 1);
    assert_eq!(
        t1_c2.halt_in_ledger(&mut ledger, 1_500, nonce_h.clone()),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(t1_c2.state(), CampaignState::Active);
    assert_eq!(t1_c2.epoch(), 1);
    assert_eq!(
        t1_c2.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_500,
            &sigs,
            &BTreeMap::new(),
            nonce_g,
        ),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(t1_c2.state(), CampaignState::Active);
    assert_eq!(
        ledger.validate_campaign_capacity(&t1_c2, 1),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(
        ledger.admit_campaign(&t1_c2, 1),
        Err(expected_tenant_err.clone())
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &t1_c2,
            "ep-1",
            "k1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(expected_tenant_err)
    );
    assert_eq!(ledger.campaign_authority_count(), 1);
    assert_eq!(ledger.tenant_campaign_authority_count(&t1), 1);

    // Tenant 2 is isolated and consumes the second global authority slot.
    ledger.sync_campaign_authority(&t2_c1)?;
    assert_eq!(ledger.campaign_authority_count(), 2);
    assert_eq!(ledger.tenant_campaign_authority_count(&t2), 1);
    assert_eq!(
        ledger
            .try_clone_for_test()?
            .with_campaign_authority_limits(1, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_global",
        })
    );
    // Setting limits equal to current counts succeeds at exact boundary.
    assert!(
        ledger
            .try_clone_for_test()?
            .with_campaign_authority_limits(2, 1)
            .is_ok()
    );

    // Tenant 3 has per-tenant headroom (0/1) but hits global authority cap (2/2) atomically.
    let expected_global_err = PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 };
    assert_eq!(
        ledger.sync_campaign_authority(&t3_c1),
        Err(expected_global_err.clone())
    );
    assert_eq!(
        t3_c1.pause_in_ledger(&mut ledger, 1_500, nonce_p.clone()),
        Err(expected_global_err.clone())
    );
    assert_eq!(t3_c1.state(), CampaignState::Active);
    assert_eq!(
        t3_c1.halt_in_ledger(&mut ledger, 1_500, nonce_h.clone()),
        Err(expected_global_err.clone())
    );
    assert_eq!(t3_c1.state(), CampaignState::Active);
    assert_eq!(
        t3_c1.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_500,
            &sigs,
            &BTreeMap::new(),
            nonce_g,
        ),
        Err(expected_global_err.clone())
    );
    assert_eq!(
        ledger.admit_campaign(&t3_c1, 1),
        Err(expected_global_err.clone())
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &t3_c1,
            "ep-1",
            "k1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(expected_global_err)
    );
    assert_eq!(ledger.campaign_authority_count(), 2);
    assert_eq!(ledger.tenant_campaign_authority_count(&t3), 0);

    // Already-registered campaign t1_c1 can still pause, evaluate gates, and halt at cap.
    assert_eq!(t1_c1.pause_in_ledger(&mut ledger, 1_510, nonce_p)?, 2);
    t1_c1.activate_in_ledger(&mut ledger)?;
    let _ = t1_c1.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_520,
        &sigs,
        &BTreeMap::new(),
        nonce_g,
    )?;
    assert_eq!(t1_c1.halt_in_ledger(&mut ledger, 1_530, nonce_h)?, 3);

    // Pruning retired t1_c1 reclaims its authority slot for tenant 1.
    assert_eq!(ledger.prune_retired_campaign(&t1_c1)?, 0);
    assert_eq!(ledger.campaign_authority_count(), 1);
    assert_eq!(ledger.tenant_campaign_authority_count(&t1), 0);

    // Tenant 1 can now register t1_c2 into the freed slot.
    ledger.sync_campaign_authority(&t1_c2)?;
    assert_eq!(ledger.campaign_authority_count(), 2);
    assert_eq!(ledger.tenant_campaign_authority_count(&t1), 1);

    // Multi-campaign per-tenant boundary checks for with_campaign_authority_limits and
    // decrement-without-removal during prune_retired_campaign.
    let mut ledger_multi = EndpointExecutionLedger::with_capacity_limits(64, 32)?
        .with_campaign_authority_limits(4, 3)?;
    let mut m1 = mk(&t1, "m1")?;
    let mut m2 = mk(&t1, "m2")?;
    ledger_multi.sync_campaign_authority(&m1)?;
    ledger_multi.sync_campaign_authority(&m2)?;
    assert_eq!(ledger_multi.tenant_campaign_authority_count(&t1), 2);
    assert!(
        ledger_multi
            .try_clone_for_test()?
            .with_campaign_authority_limits(4, 3)
            .is_ok()
    );
    assert!(
        ledger_multi
            .try_clone_for_test()?
            .with_campaign_authority_limits(4, 2)
            .is_ok()
    );
    assert_eq!(
        ledger_multi
            .try_clone_for_test()?
            .with_campaign_authority_limits(4, 1)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_campaign_authorities_per_tenant",
        })
    );
    let _ = m1.halt_in_ledger(
        &mut ledger_multi,
        1_600,
        String::from("multi-halt-m1-0123456789abcdef012"),
    )?;
    assert_eq!(ledger_multi.prune_retired_campaign(&m1)?, 0);
    assert_eq!(ledger_multi.tenant_campaign_authority_count(&t1), 1);
    let _ = m2.halt_in_ledger(
        &mut ledger_multi,
        1_610,
        String::from("multi-halt-m2-0123456789abcdef012"),
    )?;
    assert_eq!(ledger_multi.prune_retired_campaign(&m2)?, 0);
    assert_eq!(ledger_multi.tenant_campaign_authority_count(&t1), 0);
    Ok(())
}

#[test]
fn campaign_structural_digest_binds_rollout_and_rejects_conflicting_revisions()
-> Result<(), PatchError> {
    let t = tenant();
    let digest = default_content_digest();
    let win_digest = Sha256Digest::from_bytes([0xcc; 32]);
    let build = |snap: &str,
                 arts: &[&str],
                 strict_stop: bool,
                 recovery: RecoveryPlan,
                 rings: &[RingBuildSpec]|
     -> Result<CampaignRevision, PatchError> {
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-struct"),
            revision: 1,
            tenant_id: t.clone(),
            catalog_snapshot_id: snap.to_owned(),
            artifact_ids: arts.iter().map(|s| (*s).to_owned()).collect(),
            content_digest: digest,
            recovery_plan: recovery,
            ring_specs: (rings).to_vec(),
            strict_stop,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok(camp)
    };

    let base_ring = |name: &str,
                     gp: GatePolicy,
                     win_rev: &str,
                     wd: Sha256Digest,
                     eps: &[&str]|
     -> Result<RingBuildSpec, PatchError> {
        Ok(RingBuildSpec {
            template: RingTemplate {
                name: name.to_owned(),
                gate_policy: gp,
                default_window_revision_id: win_rev.to_owned(),
                default_window_registry_digest: wd,
            },
            wave_cohorts: vec![cohort_with_digest(eps)?],
        })
    };

    let r0 = base_ring("r0", gate_policy(), "win-1", win_digest, &["ep-1", "ep-2"])?;
    let base = build(
        "snap-1",
        &["pkg-1"],
        true,
        valid_recovery(None)?,
        std::slice::from_ref(&r0),
    )?;

    let mut gp_diff_min_succ = gate_policy();
    gp_diff_min_succ.min_success_rate = RationalThreshold::new(80, 100)?;
    let mut gp_diff_max_fail = gate_policy();
    gp_diff_max_fail.max_failure_rate = None;
    let mut gp_diff_sample = gate_policy();
    gp_diff_sample.minimum_sample = 1;
    let mut gp_diff_soak = gate_policy();
    gp_diff_soak.required_soak_secs = 60;
    let mut gp_diff_gap = gate_policy();
    gp_diff_gap.max_evaluation_gap_secs = 300;
    let mut gp_diff_def_age = gate_policy();
    gp_diff_def_age.default_signal_max_age_secs = 300;
    let mut gp_diff_sig = gate_policy();
    gp_diff_sig.required_signals = vec![RequiredHealthSignal::new("other-health", 600)];

    let mut rec_diff_instr = valid_recovery(None)?;
    rec_diff_instr.operator_instructions = String::from("Alternative runbook instructions.");

    let variants: Vec<CampaignRevision> = vec![
        build(
            "snap-2",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            std::slice::from_ref(&r0),
        )?,
        build(
            "snap-1",
            &["pkg-2"],
            true,
            valid_recovery(None)?,
            std::slice::from_ref(&r0),
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            false,
            valid_recovery(None)?,
            std::slice::from_ref(&r0),
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            rec_diff_instr,
            std::slice::from_ref(&r0),
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r-alt",
                gate_policy(),
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_min_succ,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_max_fail,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_sample,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_soak,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_gap,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_def_age,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gp_diff_sig,
                "win-1",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gate_policy(),
                "win-2",
                win_digest,
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gate_policy(),
                "win-1",
                Sha256Digest::from_bytes([0xdd; 32]),
                &["ep-1", "ep-2"],
            )?],
        )?,
        build(
            "snap-1",
            &["pkg-1"],
            true,
            valid_recovery(None)?,
            &[base_ring(
                "r0",
                gate_policy(),
                "win-1",
                win_digest,
                &["ep-1", "ep-3"],
            )?],
        )?,
    ];

    let mut ledger = EndpointExecutionLedger::new();
    ledger.sync_campaign_authority(&base)?;
    let expected_conflict = PatchError::ConflictingCampaignRevisionDigest {
        campaign_id: String::from("camp-struct"),
        campaign_revision: 1,
    };
    for mut variant in variants {
        assert_eq!(variant.content_digest(), base.content_digest());
        assert_ne!(variant.structural_digest(), base.structural_digest());
        assert_eq!(
            ledger.sync_campaign_authority(&variant),
            Err(expected_conflict.clone())
        );
        assert_eq!(
            ledger.admit_campaign(&variant, 1),
            Err(expected_conflict.clone())
        );
        assert_eq!(
            test_record_delivery(
                &mut ledger,
                &variant,
                "ep-1",
                "k1",
                1,
                EndpointExecutionState::Queued,
            ),
            Err(expected_conflict.clone())
        );
        assert_eq!(
            variant.pause_in_ledger(
                &mut ledger,
                1_200,
                String::from("struct-pause-0123456789abcdef0123"),
            ),
            Err(expected_conflict.clone())
        );
        assert_eq!(
            variant.halt_in_ledger(
                &mut ledger,
                1_200,
                String::from("struct-halt-0123456789abcdef01234"),
            ),
            Err(expected_conflict.clone())
        );
    }

    // TestedReversal fixture metadata also participates in structural_digest.
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let signer_id = principal("svc:reversal-lab")?;
    let keys = signer_keys("reversal-lab", 0x33);
    let authorized = [AuthorizedSigner {
        tenant_id: &t,
        principal_id: &signer_id,
        purpose: SignerPurpose::ReversalFixture,
        trusted_keys: &keys,
    }];
    let make_fixture_plan = |fixture_id: &str| -> Result<RecoveryPlan, PatchError> {
        let att = ReversalFixtureAttestation {
            tenant_id: t.clone(),
            fixture_id: fixture_id.to_owned(),
            fixture_digest: Sha256Digest::from_bytes([0x41; 32]),
            content_digest: digest,
            mechanism: MechanismGuarantee::AtomicImage,
            support_profile_id: String::from("linux-ostree-x86_64"),
            signer_id: signer_id.clone(),
            verified_at_secs: 900,
        };
        let payload = encode_reversal_fixture_payload(&att)?;
        let env = sign_envelope(SignatureDomain::PatchReversalFixture, payload, &keys)?;
        let verified = VerifiedReversalFixture::verify(att, &env, &authorized, &crypto)?;
        Ok(RecoveryPlan {
            class: RecoveryClass::TestedReversal,
            mechanism: MechanismGuarantee::AtomicImage,
            support_profile_id: String::from("linux-ostree-x86_64"),
            reversal_fixture: Some(verified),
            max_fixture_age_secs: Some(3_600),
            uninstall_window_expires_at_secs: None,
            operator_instructions: String::from("Switch back to previous OSTree deployment."),
        })
    };
    let fix_a = build(
        "snap-1",
        &["pkg-1"],
        true,
        make_fixture_plan("fix-a")?,
        std::slice::from_ref(&r0),
    )?;
    let fix_b = build(
        "snap-1",
        &["pkg-1"],
        true,
        make_fixture_plan("fix-b")?,
        &[r0],
    )?;
    assert_ne!(fix_a.structural_digest(), fix_b.structural_digest());
    Ok(())
}

#[test]
fn halt_in_ledger_reconciles_stale_epoch_and_enforces_shared_nonce_uniqueness()
-> Result<(), PatchError> {
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp_a = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-halt-recon"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_a.activate()?;
    let mut stale_b = camp_a.clone();
    let mut stale_c = camp_a.clone();

    let nonce1 = String::from("recon-nonce-1-0123456789abcdef012");
    let nonce2 = String::from("recon-nonce-2-0123456789abcdef012");
    let nonce3 = String::from("recon-nonce-3-0123456789abcdef012");
    let nonce4 = String::from("recon-nonce-4-0123456789abcdef012");

    assert_eq!(
        camp_a.pause_in_ledger(&mut ledger, 2_000, nonce1.clone())?,
        2
    );
    camp_a.activate_in_ledger(&mut ledger)?;
    assert_eq!(camp_a.pause_in_ledger(&mut ledger, 2_100, nonce2)?, 3);
    camp_a.activate_in_ledger(&mut ledger)?;

    // Stale clone cannot reuse a nonce already consumed by camp_a in shared ledger authority.
    assert_eq!(
        stale_b.halt_in_ledger(&mut ledger, 2_200, nonce1.clone()),
        Err(PatchError::ChallengeNonceReused)
    );
    assert_eq!(stale_b.state(), CampaignState::Active);
    assert_eq!(stale_b.epoch(), 1);

    // Fresh nonce on stale pre-pause clone reconciles local epoch 1 -> max(1, 3) -> 4!
    let halted_epoch = stale_b.halt_in_ledger(&mut ledger, 2_200, nonce3)?;
    assert_eq!(halted_epoch, 4);
    assert_eq!(stale_b.epoch(), 4);
    assert_eq!(stale_b.state(), CampaignState::Halted);

    // Another stale clone cannot re-halt an already authoritatively halted revision.
    assert!(matches!(
        stale_c.halt_in_ledger(&mut ledger, 2_300, nonce4),
        Err(PatchError::InvalidCampaignState { .. })
    ));
    assert_eq!(stale_c.state(), CampaignState::Active);
    assert_eq!(stale_c.epoch(), 1);

    // Stale clone reconciling against ledger max_epoch == u64::MAX fails closed to Halted.
    let mut camp_max = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-halt-recon-max"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_max.activate()?;
    let mut stale_max = camp_max.clone();
    camp_max.set_epoch_for_test(u64::MAX);
    ledger.sync_campaign_authority(&camp_max)?;
    assert_eq!(
        stale_max.halt_in_ledger(
            &mut ledger,
            2_400,
            String::from("recon-max-nonce-0123456789abcdef"),
        ),
        Err(PatchError::EpochExhausted)
    );
    assert_eq!(stale_max.state(), CampaignState::Halted);
    assert_eq!(stale_max.epoch(), u64::MAX);
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_max,
            "ep-1",
            "k-after-max-halt",
            u64::MAX,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // Shared ledger nonce history enforces FIFO eviction across > MAX_RETAINED_CHALLENGE_NONCES
    // pauses so memory stays bounded while recent nonces remain blocked.
    let mut camp_fifo = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-nonce-fifo"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_fifo.activate_in_ledger(&mut ledger)?;
    let mut last_nonce = String::new();
    for idx in 0..=(MAX_RETAINED_CHALLENGE_NONCES + 2) {
        let n = format!("fifo-nonce-{idx:04}-0123456789abcdef");
        let _ = camp_fifo.pause_in_ledger(
            &mut ledger,
            3_000 + i64::try_from(idx).unwrap_or(0),
            n.clone(),
        )?;
        camp_fifo.activate_in_ledger(&mut ledger)?;
        last_nonce = n;
    }
    assert_eq!(
        ledger
            .campaign_authority_for(&camp_fifo)
            .map(|a| a.used_challenge_nonces.len()),
        Some(MAX_RETAINED_CHALLENGE_NONCES)
    );
    let mut fifo_clone = camp_fifo.clone();
    fifo_clone.used_challenge_nonces.clear();
    assert_eq!(
        fifo_clone.pause_in_ledger(&mut ledger, 5_000, last_nonce),
        Err(PatchError::ChallengeNonceReused)
    );
    Ok(())
}

#[test]
fn stale_clone_blocked_after_promotion_and_completion_while_preserving_late_outcomes()
-> Result<(), PatchError> {
    let partial_gate = GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 1,
            denominator: 4,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 50,
            denominator: 100,
        }),
        minimum_sample: 1,
        required_soak_secs: 1,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("agent-health"),
            max_age_secs: 600,
        }],
    };

    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-progress-auth"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![
            RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: partial_gate.clone(),
                    default_window_revision_id: String::from("win-1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts: vec![
                    cohort_with_digest(&[
                        "ep-w0-ok",
                        "ep-w0-late",
                        "ep-w0-disp",
                        "ep-w0-unstarted",
                    ])?,
                    cohort_with_digest(&["ep-w1-ok", "ep-w1-unstarted"])?,
                ],
            },
            RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r1"),
                    gate_policy: partial_gate,
                    default_window_revision_id: String::from("win-1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts: vec![cohort_with_digest(&[
                    "ep-r1-ok",
                    "ep-r1-late",
                    "ep-r1-unstarted",
                ])?],
            },
        ],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;
    assert_eq!(camp.progress_generation(), 0);
    assert_eq!(camp.active_ring_index(), 0);
    assert_eq!(camp.active_wave_index(), 0);

    let mut ledger = EndpointExecutionLedger::new();

    // First cohort of the initial ring: ep-w0-ok succeeds, ep-w0-late reaches Applying,
    // ep-w0-disp reaches Dispatched, ep-w0-unstarted stays unstarted.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-w0-ok", "k-w0-ok", 1, state)?;
    }
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-w0-late", "k-w0-late", 1, state)?;
    }
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-w0-disp", "k-w0-disp", 1, state)?;
    }

    let health_at = |ts: i64| {
        [HealthSignalObservation {
            signal_id: "agent-health",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: ts,
        }]
    };

    let mut pre_promo_clone = camp.clone();
    let soak_w0 = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &health_at(1_100),
        &BTreeMap::new(),
        "promo-w0-soak-0123456789abcdef01",
    )?;
    assert!(matches!(soak_w0.decision, GateDecision::Soaking { .. }));
    let eval_w0 = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_105,
        &health_at(1_105),
        &BTreeMap::new(),
        "promo-w0-nonce-0123456789abcdef0",
    )?;
    assert!(matches!(eval_w0.decision, GateDecision::Promote { .. }));
    assert_eq!(camp.progress_generation(), 1);
    assert_eq!(camp.active_ring_index(), 0);
    assert_eq!(camp.active_wave_index(), 1);
    assert_eq!(
        ledger
            .campaign_authority_for(&camp)
            .map(CampaignAuthorityState::progress_tuple),
        Some((1, 0, 1))
    );
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| !auth.completed)
    );

    // Pre-promotion clone must be rejected for new admission, forward-dispatch replay,
    // forward-dispatch transition, gate re-evaluation, pause, and capacity reservation.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-unstarted",
            "k-w0-unstarted",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-disp",
            "k-w0-disp",
            1,
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-disp",
            "k-w0-disp",
            1,
            EndpointExecutionState::Applying,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    assert_eq!(
        pre_promo_clone.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_110,
            &health_at(1_110),
            &BTreeMap::new(),
            "stale-gate-nonce-0123456789abcde",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    assert_eq!(
        pre_promo_clone.pause_in_ledger(
            &mut ledger,
            1_115,
            String::from("stale-pause-nonce-0123456789abcd"),
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    assert_eq!(
        ledger.admit_campaign(&pre_promo_clone, 1),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );

    // Late outcome and recovery transitions for already-dispatched earlier-cohort endpoints
    // remain accepted and never regress authoritative progress state.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-late",
            "k-w0-late",
            1,
            EndpointExecutionState::RebootPending,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-w0-late",
            "k-w0-late",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-disp",
            "k-w0-disp",
            1,
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_promo_clone,
            "ep-w0-disp",
            "k-w0-disp",
            1,
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        ledger
            .campaign_authority_for(&camp)
            .map(CampaignAuthorityState::progress_tuple),
        Some((1, 0, 1))
    );
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| !auth.completed)
    );

    // Advance the second cohort of the initial ring to the first cohort of the next ring.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-w1-ok", "k-w1-ok", 1, state)?;
    }
    let soak_w1 = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_200,
        &health_at(1_200),
        &BTreeMap::new(),
        "promo-w1-soak-0123456789abcdef01",
    )?;
    assert!(matches!(soak_w1.decision, GateDecision::Soaking { .. }));
    let eval_w1 = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_205,
        &health_at(1_205),
        &BTreeMap::new(),
        "promo-w1-nonce-0123456789abcdef0",
    )?;
    assert!(matches!(eval_w1.decision, GateDecision::Promote { .. }));
    assert_eq!(camp.progress_generation(), 2);
    assert_eq!(camp.active_ring_index(), 1);
    assert_eq!(camp.active_wave_index(), 0);
    assert_eq!(
        ledger
            .campaign_authority_for(&camp)
            .map(CampaignAuthorityState::progress_tuple),
        Some((2, 1, 0))
    );
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| !auth.completed)
    );

    // Advance the final cohort to Completed while ep-r1-unstarted is unstarted and ep-r1-late is Applying.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-r1-ok", "k-r1-ok", 1, state)?;
    }
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-r1-late", "k-r1-late", 1, state)?;
    }
    let mut pre_complete_clone = camp.clone();
    let soak_complete = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_300,
        &health_at(1_300),
        &BTreeMap::new(),
        "promo-r1-soak-0123456789abcdef01",
    )?;
    assert!(matches!(
        soak_complete.decision,
        GateDecision::Soaking { .. }
    ));
    let eval_complete = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_305,
        &health_at(1_305),
        &BTreeMap::new(),
        "promo-r1-nonce-0123456789abcdef0",
    )?;
    assert!(matches!(
        eval_complete.decision,
        GateDecision::Promote { .. }
    ));
    assert_eq!(camp.state(), CampaignState::Completed);
    assert_eq!(camp.progress_generation(), 3);
    assert_eq!(
        ledger
            .campaign_authority_for(&camp)
            .map(CampaignAuthorityState::progress_tuple),
        Some((3, 1, 0))
    );
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| auth.completed)
    );
    // Re-syncing the already-completed campaign must preserve completed=true monotonically.
    ledger.sync_campaign_authority(&camp)?;
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| auth.completed)
    );

    // Pre-completion clone must be rejected everywhere for forward dispatch, promotion,
    // pause, halt, and reservation.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_complete_clone,
            "ep-r1-unstarted",
            "k-r1-unstarted",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &pre_complete_clone,
            "ep-r1-late",
            "k-r1-late",
            1,
            EndpointExecutionState::Applying,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        pre_complete_clone.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_310,
            &health_at(1_310),
            &BTreeMap::new(),
            "stale-complete-gate-0123456789ab",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        pre_complete_clone.pause_in_ledger(
            &mut ledger,
            1_315,
            String::from("stale-complete-pause-0123456789a"),
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        pre_complete_clone.halt_in_ledger(
            &mut ledger,
            1_320,
            String::from("stale-complete-halt-0123456789ab"),
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        ledger.admit_campaign(&pre_complete_clone, 1),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );

    // Late outcome for already-applying ep-r1-late still succeeds after completion.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-r1-late",
            "k-r1-late",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        ledger
            .campaign_authority_for(&camp)
            .map(CampaignAuthorityState::progress_tuple),
        Some((3, 1, 0))
    );
    assert!(
        ledger
            .campaign_authority_for(&camp)
            .is_some_and(|auth| auth.completed)
    );
    Ok(())
}

#[test]
fn divergent_same_epoch_nonce_merge_enforces_hard_cap_atomically() -> Result<(), PatchError> {
    let mut base = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-divergent-nonces"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    base.activate()?;

    let mut ledger = EndpointExecutionLedger::new();
    let shared_nonce = String::from("div-nonce-0000-0123456789abcdef0");

    // 256 divergent clones paused independently at generation 2 saturate the retention bound.
    for idx in 0..MAX_RETAINED_CHALLENGE_NONCES {
        let mut clone = base.clone();
        let nonce = if idx == 0 {
            shared_nonce.clone()
        } else {
            format!("div-nonce-{idx:04}-0123456789abcdef0")
        };
        let epoch = clone.pause(2_000, nonce)?;
        assert_eq!(epoch, 2);
        ledger.sync_campaign_authority(&clone)?;
    }

    let snapshot_before_overflow =
        ledger
            .campaign_authority_for(&base)
            .cloned()
            .ok_or(PatchError::InvalidCampaignState {
                reason: "authority entry must exist after 256 syncs",
            })?;
    assert_eq!(
        snapshot_before_overflow.used_challenge_nonces.len(),
        MAX_RETAINED_CHALLENGE_NONCES
    );
    assert_eq!(
        snapshot_before_overflow.used_challenge_nonce_queue.len(),
        MAX_RETAINED_CHALLENGE_NONCES
    );
    assert!(!snapshot_before_overflow.halted);

    // Idempotent resync of an already-recorded nonce still succeeds at exact capacity.
    let mut duplicate_clone = base.clone();
    let _ = duplicate_clone.pause(2_001, shared_nonce.clone())?;
    ledger.sync_campaign_authority(&duplicate_clone)?;
    assert_eq!(
        ledger.campaign_authority_for(&base),
        Some(&snapshot_before_overflow)
    );

    // 257th divergent clone halting at generation 2 with a new nonce must fail closed atomically:
    // neither collection exceeds MAX_RETAINED_CHALLENGE_NONCES, no replay-relevant entry is
    // evicted, and authority state (including halted=false) remains completely unchanged.
    let mut overflow_clone = base.clone();
    let overflow_nonce = String::from("div-overflow-257-0123456789abcdef");
    let _ = overflow_clone.halt(2_005, overflow_nonce.clone())?;
    assert_eq!(
        ledger.sync_campaign_authority(&overflow_clone),
        Err(PatchError::ExecutionLedgerCapacityExceeded {
            max_entries: MAX_RETAINED_CHALLENGE_NONCES,
        })
    );
    let after_overflow =
        ledger
            .campaign_authority_for(&base)
            .ok_or(PatchError::InvalidCampaignState {
                reason: "authority entry must remain intact after rejected sync",
            })?;
    assert_eq!(after_overflow, &snapshot_before_overflow);
    assert!(!after_overflow.halted);
    assert!(
        !after_overflow
            .used_challenge_nonces
            .contains(&overflow_nonce)
    );
    assert!(after_overflow.used_challenge_nonces.contains(&shared_nonce));

    // Refreshing shared_nonce at generation 3 (from a clone that paused once with another
    // nonce and then paused again with shared_nonce) raises shared_nonce's retained generation
    // to 3 so subsequent generation-3 entries evict stale generation-2 entries while preserving
    // shared_nonce as replay-relevant.
    let mut clone_ep3_refresh = base.clone();
    let _ = clone_ep3_refresh.pause(2_010, String::from("div-nonce-0001-0123456789abcdef0"))?;
    clone_ep3_refresh.activate()?;
    let _ = clone_ep3_refresh.pause(2_020, shared_nonce.clone())?;
    ledger.sync_campaign_authority(&clone_ep3_refresh)?;

    for idx in 1..MAX_RETAINED_CHALLENGE_NONCES {
        let mut clone = base.clone();
        let _ = clone.pause(2_030, format!("div-nonce-{idx:04}-0123456789abcdef0"))?;
        clone.activate()?;
        let _ = clone.pause(2_040, format!("ep3-nonce-{idx:04}-0123456789abcdef0"))?;
        ledger.sync_campaign_authority(&clone)?;
    }
    let ep3_auth =
        ledger
            .campaign_authority_for(&base)
            .ok_or(PatchError::InvalidCampaignState {
                reason: "authority entry must exist after generation advance",
            })?;
    assert_eq!(ep3_auth.max_epoch, 3);
    assert_eq!(
        ep3_auth.used_challenge_nonces.len(),
        MAX_RETAINED_CHALLENGE_NONCES
    );
    assert_eq!(
        ep3_auth.used_challenge_nonce_queue.len(),
        MAX_RETAINED_CHALLENGE_NONCES
    );
    assert!(ep3_auth.used_challenge_nonces.contains(&shared_nonce));

    // Now all 256 retained entries have epoch == 3, so another new nonce at the same
    // generation must fail closed atomically without mutating the ledger authority state.
    let ep3_snapshot = ep3_auth.clone();
    let mut ep3_overflow = base.clone();
    let _ = ep3_overflow.pause(2_050, String::from("ep3-pre-over-257-0123456789abcdef"))?;
    ep3_overflow.activate()?;
    let _ = ep3_overflow.pause(2_060, String::from("ep3-overflow-257-0123456789abcdef"))?;
    assert_eq!(
        ledger.sync_campaign_authority(&ep3_overflow),
        Err(PatchError::ExecutionLedgerCapacityExceeded {
            max_entries: MAX_RETAINED_CHALLENGE_NONCES,
        })
    );
    assert_eq!(ledger.campaign_authority_for(&base), Some(&ep3_snapshot));
    Ok(())
}

#[test]
fn ledger_pause_and_resume_block_stale_clone_dispatch_and_epoch_hijack() -> Result<(), PatchError> {
    let mut ledger = EndpointExecutionLedger::default();
    let site_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("site:hospital-a"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
        interval: WindowInterval {
            start_utc: 1_000,
            end_utc: 2_000,
        },
    };
    let registry = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-1"),
        windows: vec![site_window],
        endpoint_scope_memberships: memberships(&[
            ("ep-1", &["site:hospital-a"]),
            ("ep-2", &["site:hospital-a"]),
        ]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let recovery = valid_recovery(Some(2_500))?;
    let registry_digest = compute_window_registry_digest(&registry)?;
    let tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: registry_digest,
    };
    let specs = [RingBuildSpec {
        template: tpl,
        wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2"])?],
    }];
    let mut draft = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-pause-auth"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery.clone(),
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    let mut stale_draft = draft.clone();
    draft.activate_in_ledger(&mut ledger)?;
    let stale_pre_pause = draft.clone();

    // Pause authoritatively in the ledger.
    let mut paused = draft.clone();
    let new_epoch = paused.pause_in_ledger(
        &mut ledger,
        1_200,
        String::from("pause-auth-nonce-0123456789abcdef"),
    )?;
    assert_eq!(new_epoch, 2);

    let scopes = BTreeSet::from([String::from("site:hospital-a")]);
    let env = ExecutionEnvironment::PersistentHost;
    let pw_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let pw_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let safety_ok = SafetyEvaluationInput {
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
    let stale_admit_req = EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_revision: stale_pre_pause.revision(),
        lease_content_digest: stale_pre_pause.content_digest(),
        lease_epoch: 1,
        endpoint_online: true,
        now_secs: 1_210,
        start_utc_secs: 1_220,
        max_duration_secs: 300,
        safe_stop_margin_secs: 100,
        window_registry: &registry,
        candidate_recovery_plan: &recovery,
        environment: &env,
        power_policy: &pw_policy,
        power_state: &pw_state,
        safety_input: &safety_ok,
    };

    // Stale pre-pause clone cannot issue/renew leases, admit executions, record deliveries,
    // or evaluate gates while paused in the ledger.
    assert!(!stale_pre_pause.can_issue_or_renew_lease_in_ledger(&ledger, 1));
    assert!(!paused.can_issue_or_renew_lease_in_ledger(&ledger, 2));
    assert_eq!(
        stale_pre_pause.admit_endpoint_execution_in_ledger(&ledger, &stale_admit_req),
        Err(PatchError::StaleCampaignEpoch {
            presented_epoch: 1,
            current_epoch: 2,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_pre_pause,
            "ep-1",
            "idem-1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::StaleCampaignEpoch {
            presented_epoch: 1,
            current_epoch: 2,
        })
    );

    // A rogue clone mutating locally via local pause/activate cannot hijack ledger max_epoch
    // or clear the authoritative pause through record_delivery or gate evaluation.
    let mut rogue = stale_pre_pause.clone();
    let _ = rogue.pause(1_215, String::from("rogue-local-nonce-0123456789abcdef"))?;
    rogue.activate()?;
    assert_eq!(rogue.epoch(), 2);
    assert!(!rogue.can_issue_or_renew_lease_in_ledger(&ledger, 2));
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rogue,
            "ep-1",
            "idem-rogue",
            2,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively paused in execution ledger",
        })
    );
    let healthy = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_225,
    }];
    let empty_unstarted = BTreeMap::new();
    assert_eq!(
        rogue.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_230,
            &healthy,
            &empty_unstarted,
            "rogue-gate-halt-0123456789abcdef",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively paused in execution ledger",
        })
    );
    let auth_while_paused =
        ledger
            .campaign_authority_for(&paused)
            .ok_or(PatchError::InvalidCampaignState {
                reason: "authority must exist while paused",
            })?;
    assert!(auth_while_paused.paused);
    assert_eq!(auth_while_paused.max_epoch, 2);

    // Stale draft clone cannot resume over the authoritative pause.
    assert_eq!(
        stale_draft.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "draft campaign cannot activate over an already-activated ledger authority",
        })
    );

    // Pause status evaluated against the ledger reflects authoritative pause even if queried
    // through a stale clone, and transitions to NotPaused after authoritative resumption.
    let ep_signer = principal("ep-1-signer")?;
    assert_eq!(
        stale_pre_pause.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-1",
                expected_endpoint_signer: &ep_signer,
                receipt: None,
                lease_expires_at_secs: 1_300,
                clock_uncertainty_secs: 10,
                now_secs: 1_240,
            },
        )?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );

    let stale_paused = paused.clone();
    paused.activate_in_ledger(&mut ledger)?;
    assert_eq!(
        stale_paused.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-1",
                expected_endpoint_signer: &ep_signer,
                receipt: None,
                lease_expires_at_secs: 1_300,
                clock_uncertainty_secs: 10,
                now_secs: 1_250,
            },
        )?,
        EffectivePauseStatus::NotPaused
    );
    // Active clone at authoritative epoch 2 can now admit executions, issue leases, and record
    // deliveries.
    assert!(paused.can_issue_or_renew_lease_in_ledger(&ledger, 2));
    let _ = paused.admit_endpoint_execution_in_ledger(
        &ledger,
        &EndpointAdmissionRequest {
            lease_epoch: 2,
            ..stale_admit_req
        },
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &paused,
            "ep-1",
            "idem-resumed",
            2,
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &paused,
            "ep-1",
            "idem-resumed",
            2,
            EndpointExecutionState::Dispatched,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &paused,
            "ep-1",
            "idem-resumed",
            2,
            EndpointExecutionState::Applying,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &paused,
            "ep-1",
            "idem-resumed",
            2,
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    Ok(())
}

#[test]
fn interleaved_clone_gate_evaluation_syncs_soak_resets_and_version_limits() -> Result<(), PatchError>
{
    let mut ledger = EndpointExecutionLedger::default();
    let tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let specs = [RingBuildSpec {
        template: tpl,
        wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2"])?],
    }];
    let mut camp_a = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-soak-sync"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: (specs).to_vec(),
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_a.activate_in_ledger(&mut ledger)?;
    for (ep, key) in [("ep-1", "idem-1"), ("ep-2", "idem-2")] {
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut ledger, &camp_a, ep, key, 1, state)?;
        }
    }

    // Start soak on camp_a at t=1_100 (evaluation_version becomes 1).
    let empty_unstarted = BTreeMap::new();
    let healthy_1100 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let mut camp_b = camp_a.clone();
    let d1 = camp_a.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &healthy_1100,
        &empty_unstarted,
        "soak-halt-nonce-01-0123456789abcd",
    )?;
    assert!(matches!(d1.decision, GateDecision::Soaking { .. }));
    assert_eq!(camp_a.evaluation_version(), 1);

    // Stale clone camp_b (still at evaluation_version 0) is rejected as stale.
    assert_eq!(
        camp_b.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_150,
            &healthy_1100,
            &empty_unstarted,
            "soak-halt-nonce-02-0123456789abcd",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision gate evaluation version is stale relative to execution ledger",
        })
    );

    // Clone after soak start; cause a soak reset via Unknown signal at t=1_200.
    let mut camp_after_start = camp_a.clone();
    let unknown_1200 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Unknown),
        observed_at_secs: 1_200,
    }];
    let d2 = camp_a.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_200,
        &unknown_1200,
        &empty_unstarted,
        "soak-halt-nonce-03-0123456789abcd",
    )?;
    assert_eq!(d2.decision, GateDecision::Unknown);
    assert_eq!(camp_a.evaluation_version(), 2);

    // The pre-reset clone cannot promote by skipping the reset.
    let healthy_1500 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_500,
    }];
    assert_eq!(
        camp_after_start.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_500,
            &healthy_1500,
            &empty_unstarted,
            "soak-halt-nonce-04-0123456789abcd",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision gate evaluation version is stale relative to execution ledger",
        })
    );

    // Restart soak at t=1_500, then test clock regression against authoritative soak clock.
    let d3 = camp_a.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_500,
        &healthy_1500,
        &empty_unstarted,
        "soak-halt-nonce-05-0123456789abcd",
    )?;
    assert!(matches!(d3.decision, GateDecision::Soaking { .. }));
    let healthy_1499 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_499,
    }];
    let d_regress = camp_a.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_499,
        &healthy_1499,
        &empty_unstarted,
        "soak-halt-nonce-06-0123456789abcd",
    );
    assert!(matches!(d_regress, Err(PatchError::Gate(_))));

    // Test evaluation_version saturation fails closed without mutating ledger authority.
    let mut camp_max = camp_a.clone();
    camp_max.set_evaluation_version_for_test(u64::MAX);
    ledger.sync_campaign_authority(&camp_max)?;
    let before_sat = ledger.campaign_authority_for(&camp_max).cloned();
    assert_eq!(
        camp_max.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            1_510,
            &healthy_1500,
            &empty_unstarted,
            "soak-halt-nonce-07-0123456789abcd",
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign gate evaluation version exhausted",
        })
    );
    assert_eq!(
        ledger.campaign_authority_for(&camp_max),
        before_sat.as_ref()
    );
    Ok(())
}

#[test]
fn rejected_operations_do_not_persist_reclaimed_watermarks_and_full_quota_allows_terminal_reporting()
-> Result<(), PatchError> {
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(tenant(), "camp-arch-ro", 5);

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(1, 1)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;

    // Prepare a valid active campaign at revision 6 (> archived HWM 5) and a retired revision 4.
    let mut rev6 = build_active_campaign_with_params(
        "camp-arch-ro",
        6,
        tenant(),
        default_content_digest(),
        &["ep-1", "ep-2"],
    )?;
    let rev4 = build_active_campaign_with_params(
        "camp-arch-ro",
        4,
        tenant(),
        default_content_digest(),
        &["ep-1", "ep-2"],
    )?;

    // Rejected retired revision must NOT persist any reclaimed watermark.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev4,
            "ep-1",
            "idem-r4",
            1,
            EndpointExecutionState::VerifiedSucceeded,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-arch-ro"),
            presented_revision: 4,
            retired_high_water_mark: 5,
        })
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 0);
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&tenant()), 0);

    // Rejected pause (bad nonce) must NOT persist any reclaimed watermark either.
    assert_eq!(
        rev6.pause_in_ledger(&mut ledger, 1_020, String::from("short")),
        Err(PatchError::WeakChallengeNonce)
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 0);

    // Now verify:
    // 1. Saturated reclaimed-watermark quota fails closed on NEW forward dispatch/admission
    //    for an unanchored archived campaign (`camp-quota-b`).
    // 2. An already-dispatched in-flight execution (`camp-quota-inflight`) can STILL report
    //    late terminal outcomes (`VerifiedSucceeded`) and safety halts (`halt_in_ledger`)
    //    without quota DoS!
    let shared_archive = Arc::new(TestRetiredArchive::new());
    shared_archive.insert(tenant(), "camp-quota-a", 3);
    shared_archive.insert(tenant(), "camp-quota-b", 4);
    let mut tight_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(2, 2)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(
            Arc::clone(&shared_archive) as Arc<dyn RetiredCampaignArchive>
        )?;
    let mut camp_a = build_active_campaign_with_params(
        "camp-quota-a",
        4,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let camp_inflight = build_active_campaign_with_params(
        "camp-quota-inflight",
        5,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let mut camp_b_active = build_active_campaign_with_params(
        "camp-quota-b",
        5,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let camp_b_retired = build_active_campaign_with_params(
        "camp-quota-b",
        4,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;

    // Queue and advance camp_inflight BEFORE its archive HWM appears (or before quota fills).
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let _ = test_record_delivery(
            &mut tight_ledger,
            &camp_inflight,
            "ep-1",
            "idem-qi",
            1,
            state,
        )?;
    }
    shared_archive.insert(tenant(), "camp-quota-inflight", 4);

    // Committing camp_a consumes the single reclaimed-watermark slot (1/1).
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut tight_ledger, &camp_a, "ep-1", "idem-qa", 1, state)?;
    }
    assert_eq!(tight_ledger.reclaimed_watermark_count(), 1);
    assert_eq!(tight_ledger.tenant_reclaimed_watermark_count(&tenant()), 1);

    // Even with reclaimed-watermark quota 1/1 full:
    // - camp_b_retired fails closed as retired,
    // - NEW forward dispatch/admission for unanchored camp_b_active fails closed on quota
    //   (never silently skipping continuity-floor persistence),
    // - ALREADY-in-flight camp_inflight can still report VerifiedSucceeded, and safety halt
    //   on camp_a still succeeds!
    assert_eq!(
        test_record_delivery(
            &mut tight_ledger,
            &camp_b_retired,
            "ep-1",
            "idem-qbr",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-quota-b"),
            presented_revision: 4,
            retired_high_water_mark: 4,
        })
    );
    assert_eq!(
        test_record_delivery(
            &mut tight_ledger,
            &camp_b_active,
            "ep-1",
            "idem-qba",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    assert_eq!(
        tight_ledger.validate_campaign_capacity(&camp_b_active, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    assert_eq!(
        tight_ledger.admit_campaign(&camp_b_active, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    // Pause & halt safety stops remain unblocked even when quota is saturated.
    let _ = camp_b_active.halt_in_ledger(
        &mut tight_ledger,
        1_050,
        String::from("halt-quota-b-nonce-0123456789abcd"),
    )?;
    let outcome = test_record_delivery(
        &mut tight_ledger,
        &camp_inflight,
        "ep-1",
        "idem-qi",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    assert_eq!(outcome, DeliveryOutcome::Transitioned);
    assert_eq!(tight_ledger.reclaimed_watermark_count(), 1);
    let _ = camp_a.halt_in_ledger(
        &mut tight_ledger,
        1_080,
        String::from("halt-quota-a-nonce-0123456789abcd"),
    )?;

    // Verify per-tenant limit (1) independently of global limit (2): tenant A fills its single
    // per-tenant slot while global capacity still has room; a second tenant-A campaign fails
    // closed on per-tenant quota, whereas tenant B can still use the remaining global slot.
    let tenant_b = TenantId::from_bytes([0xbb; 16]);
    let split_archive = Arc::new(TestRetiredArchive::new());
    split_archive.insert(tenant(), "camp-split-a1", 2);
    split_archive.insert(tenant(), "camp-split-a2", 2);
    split_archive.insert(tenant_b.clone(), "camp-split-b1", 2);
    let mut per_tenant_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 2)?
        .with_reclaimed_watermark_limits(2, 1)?
        .with_retired_campaign_archive(
            Arc::clone(&split_archive) as Arc<dyn RetiredCampaignArchive>
        )?;
    let split_a1 = build_active_campaign_with_params(
        "camp-split-a1",
        3,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let split_a2 = build_active_campaign_with_params(
        "camp-split-a2",
        3,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let split_b1 = build_active_campaign_with_params(
        "camp-split-b1",
        3,
        tenant_b.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let _ = test_record_delivery(
        &mut per_tenant_ledger,
        &split_a1,
        "ep-1",
        "idem-sa1",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(per_tenant_ledger.reclaimed_watermark_count(), 1);
    assert_eq!(
        per_tenant_ledger.tenant_reclaimed_watermark_count(&tenant()),
        1
    );
    assert_eq!(
        test_record_delivery(
            &mut per_tenant_ledger,
            &split_a2,
            "ep-1",
            "idem-sa2",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    assert_eq!(per_tenant_ledger.reclaimed_watermark_count(), 1);
    assert_eq!(
        per_tenant_ledger.tenant_reclaimed_watermark_count(&tenant()),
        1
    );
    let _ = test_record_delivery(
        &mut per_tenant_ledger,
        &split_b1,
        "ep-1",
        "idem-sb1",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(per_tenant_ledger.reclaimed_watermark_count(), 2);
    assert_eq!(
        per_tenant_ledger.tenant_reclaimed_watermark_count(&tenant_b),
        1
    );

    // Verify global limit (2) independently of per-tenant limit (2): after tenant A (1) and
    // tenant B (1) fill the global cap of 2, tenant A still has per-tenant headroom (1 < 2),
    // yet a second tenant-A campaign fails closed on the global cap.
    let mut global_cap_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 2)?
        .with_reclaimed_watermark_limits(2, 2)?
        .with_retired_campaign_archive(
            Arc::clone(&split_archive) as Arc<dyn RetiredCampaignArchive>
        )?;
    let _ = test_record_delivery(
        &mut global_cap_ledger,
        &split_a1,
        "ep-1",
        "idem-ga1",
        1,
        EndpointExecutionState::Queued,
    )?;
    let _ = test_record_delivery(
        &mut global_cap_ledger,
        &split_b1,
        "ep-1",
        "idem-gb1",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(global_cap_ledger.reclaimed_watermark_count(), 2);
    assert_eq!(
        test_record_delivery(
            &mut global_cap_ledger,
            &split_a2,
            "ep-1",
            "idem-ga2",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(global_cap_ledger.reclaimed_watermark_count(), 2);
    assert_eq!(
        global_cap_ledger.tenant_reclaimed_watermark_count(&tenant()),
        1
    );
    Ok(())
}

#[test]
fn prune_retired_campaign_requires_authoritative_terminal_state_in_ledger() -> Result<(), PatchError>
{
    let mut ledger = EndpointExecutionLedger::default();
    let mut camp = build_active_campaign_with_params(
        "camp-prune-auth",
        1,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-p1", 1, state)?;
    }

    // Locally halting a detached clone does NOT authorize pruning while ledger authority is
    // still non-terminal.
    let mut local_halted = camp.clone();
    let _ = local_halted.halt(1_020, String::from("local-halt-nonce-0123456789abcdef"))?;
    assert_eq!(
        ledger.prune_retired_campaign(&local_halted),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is not authoritatively halted or completed in execution ledger",
        })
    );

    // Authoritative halt in the ledger permits pruning cleanly.
    let _ = camp.halt_in_ledger(
        &mut ledger,
        1_030,
        String::from("auth-halt-nonce-0123456789abcdef0"),
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp)?, 1);
    Ok(())
}

#[test]
fn durable_floor_anchor_offload_supports_unbounded_lifecycles_and_detects_archive_regression()
-> Result<(), PatchError> {
    let t1 = tenant();
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::new());

    // Offloading without a configured anchor fails closed.
    let mut no_anchor_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(1, 1)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    assert_eq!(
        no_anchor_ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t1.clone(),
            String::from("camp-0"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "no durable retired floor anchor configured",
        })
    );

    // With reclaimed_watermark_limits(1, 1) and retired_campaign_limits(1, 1), offload
    // allows processing 4 distinct campaign lifecycles (> global cap 1) while preserving
    // archive regression detection for every offloaded campaign.
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(1, 1)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    for idx in 1..=4u64 {
        let cid = format!("camp-life-{idx}");
        let mut camp = build_active_campaign_with_params(
            &cid,
            idx,
            t1.clone(),
            default_content_digest(),
            &["ep-1"],
        )?;
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-life", 1, state)?;
        }
        let halt_nonce = format!("halt-life-{idx:02}-nonce-0123456789abcd");
        let _ = camp.halt_in_ledger(
            &mut ledger,
            1_100 + i64::from(u32::try_from(idx).unwrap_or(0)),
            halt_nonce,
        )?;
        assert_eq!(ledger.prune_retired_campaign(&camp)?, 1);
        archive.insert(t1.clone(), &cid, idx);
        assert_eq!(
            ledger.reclaim_archived_retired_markers(&[(t1.clone(), cid.clone())])?,
            1
        );
        assert_eq!(ledger.reclaimed_watermark_count(), 1);
        assert_eq!(
            ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(t1.clone(), cid.clone(),)])?,
            1
        );
        assert_eq!(ledger.reclaimed_watermark_count(), 0);
        assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 0);
        assert_eq!(ledger.durable_floor_anchor_generation(&t1), idx);
    }
    assert_eq!(anchor.floor_count()?, 4);

    // Lookup of an offloaded key succeeds without consuming an in-memory reclaimed slot.
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-life-2")?,
        Some(2)
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 0);

    // Archive regression on an offloaded key fails closed across lookups & forward admission.
    archive.insert(t1.clone(), "camp-life-2", 1);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-life-2"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    let camp2_rev3 = build_active_campaign_with_params(
        "camp-life-2",
        3,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    assert_eq!(
        ledger.validate_campaign_capacity(&camp2_rev3, 1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    archive.insert(t1.clone(), "camp-life-2", 2);

    // Replacing durable anchor with a regressed empty anchor fails closed without mutation.
    let regressed_anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::new());
    assert_eq!(
        ledger.set_durable_floor_anchor(
            Arc::clone(&regressed_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor missing expected tenant checkpoint",
        })
    );
    assert_eq!(ledger.durable_floor_anchor_generation(&t1), 4);

    // Snapshot export/restore preserves durable_floor_anchor_checkpoints and enforces
    // anchor presence, identity, digest, and continuity after restart.
    let exported = ledger.export_retired_markers()?;
    let exported_cp =
        exported
            .durable_floor_anchor_checkpoints
            .get(&t1)
            .ok_or(PatchError::InvalidField {
                field: "durable_floor_anchor_checkpoints",
            })?;
    assert_eq!(exported_cp.generation, 4);
    assert_eq!(exported_cp.anchor_id, "in-memory-test-anchor");

    // Restoring generation 0 fails closed.
    let mut zero_gen_snap = exported.clone();
    let mut bad_cp = exported_cp.clone();
    bad_cp.generation = 0;
    zero_gen_snap
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), bad_cp);
    let mut restarted = EndpointExecutionLedger::new();
    assert_eq!(
        restarted.restore_retired_markers(&zero_gen_snap),
        Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        })
    );

    // Restoring without anchor records the required checkpoint so lookups fail closed until
    // the real anchor is attached.
    assert_eq!(restarted.restore_retired_markers(&exported)?, 0);
    assert_eq!(restarted.durable_floor_anchor_generation(&t1), 4);
    assert_eq!(
        restarted.durable_floor_anchor_checkpoint(&t1),
        Some(exported_cp)
    );
    restarted
        .set_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)
        .ok();
    assert_eq!(
        restarted.effective_retired_revision_high_water_mark(&t1, "camp-life-2"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor required for previously offloaded tenant continuity floors",
        })
    );
    // Attaching regressed anchor fails closed; attaching valid anchor restores full operation.
    assert_eq!(
        restarted.set_durable_floor_anchor(
            Arc::clone(&regressed_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor missing expected tenant checkpoint",
        })
    );
    restarted.set_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    restarted
        .set_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    assert_eq!(
        restarted.effective_retired_revision_high_water_mark(&t1, "camp-life-2")?,
        Some(2)
    );
    Ok(())
}

#[test]
fn prune_retired_campaign_and_reclaim_covered_revisions_purge_superseded_earlier_revisions()
-> Result<(), PatchError> {
    let t1 = tenant();
    let digest_r1 = Sha256Digest::from_bytes([0x11; 32]);
    let digest_r2 = Sha256Digest::from_bytes([0x22; 32]);
    let digest_r3 = Sha256Digest::from_bytes([0x33; 32]);

    let mut ledger = EndpointExecutionLedger::with_capacity_limits(16, 16)?;
    let rev1 = build_active_campaign_with_params(
        "camp-multi-rev",
        1,
        t1.clone(),
        digest_r1,
        &["ep-1", "ep-2"],
    )?;
    let rev2 =
        build_active_campaign_with_params("camp-multi-rev", 2, t1.clone(), digest_r2, &["ep-1"])?;
    let mut rev3 =
        build_active_campaign_with_params("camp-multi-rev", 3, t1.clone(), digest_r3, &["ep-1"])?;

    // Reserve & record terminal deliveries on rev1 (including a compacted tombstone) and rev2.
    ledger.admit_campaign(&rev1, 2)?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &rev1, "ep-1", "idem-r1", 1, state)?;
    }
    assert_eq!(ledger.compact_terminal_records_for_tenant(&t1), 1);

    ledger.admit_campaign(&rev2, 2)?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::FailedTerminal,
    ] {
        let _ = test_record_delivery(&mut ledger, &rev2, "ep-1", "idem-r2", 1, state)?;
    }

    // Record terminal delivery on rev3, halt authoritatively, and prune rev3.
    ledger.admit_campaign(&rev3, 2)?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &rev3, "ep-1", "idem-r3", 1, state)?;
    }
    let _ = rev3.halt_in_ledger(
        &mut ledger,
        1_200,
        String::from("halt-multi-rev-nonce-0123456789ab"),
    )?;

    assert_eq!(ledger.campaign_authority_count(), 3);
    assert_eq!(ledger.len(), 3);
    let removed = ledger.prune_retired_campaign(&rev3)?;
    assert_eq!(removed, 3);
    assert_eq!(ledger.len(), 0);
    assert_eq!(ledger.tombstone_count(), 0);
    assert_eq!(ledger.tenant_entry_count(&t1), 0);
    assert_eq!(ledger.campaign_authority_count(), 0);
    assert_eq!(ledger.tenant_campaign_authority_count(&t1), 0);

    // Verify reclaim_covered_retired_revisions cleans residual entries covered by an explicit
    // retired HWM and returns Ok(0) when no HWM is present.
    let mut ledger2 = EndpointExecutionLedger::with_capacity_limits(16, 16)?;
    assert_eq!(
        ledger2.reclaim_covered_retired_revisions(&t1, "bad:id"),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(
        ledger2.reclaim_covered_retired_revisions(&t1, "camp-unretired")?,
        0
    );
    let rev_a =
        build_active_campaign_with_params("camp-direct-hwm", 1, t1.clone(), digest_r1, &["ep-1"])?;
    ledger2.admit_campaign(&rev_a, 2)?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger2, &rev_a, "ep-1", "idem-dh", 1, state)?;
    }
    ledger2.record_retired_revision_high_water_mark(t1.clone(), "camp-direct-hwm", 1)?;
    assert_eq!(
        ledger2.reclaim_covered_retired_revisions(&t1, "camp-direct-hwm")?,
        1
    );
    assert_eq!(ledger2.len(), 0);
    assert_eq!(ledger2.campaign_authority_count(), 0);
    Ok(())
}

#[test]
fn emit_patch_compliance_evidence_from_ledger_requires_recorded_execution() -> Result<(), PatchError>
{
    let t1 = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let signer = principal("svc:compliance-emitter")?;
    let keys = signer_keys("compliance-emitter", 0x91);
    let auth = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &keys,
    }];
    let policy_digest = Sha256Digest::from_bytes([0xab; 32]);

    let mut ledger = EndpointExecutionLedger::new();
    let camp = build_active_campaign_with_params(
        "camp-ev-ledger",
        1,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;

    // Before recording the execution in the ledger, ledger-backed emission fails closed.
    let dummy_record = EndpointExecutionRecord {
        tenant_id: t1.clone(),
        campaign_id: String::from("camp-ev-ledger"),
        campaign_revision: 1,
        campaign_epoch: 1,
        content_digest: default_content_digest(),
        endpoint_id: String::from("ep-1"),
        idempotency_key: String::from("idem-ev-1"),
        retry_ordinal: 1,
        admitted_window: default_admitted_window(),
        admitted_window_revision_id: String::from("win-rev-1"),
        admitted_window_registry_digest: Sha256Digest::from_bytes([0u8; 32]),
        state: EndpointExecutionState::VerifiedSucceeded,
        attempt: 4,
    };
    let payload = build_patch_compliance_evidence_signing_payload(
        &dummy_record,
        crypto.expected_suite,
        &ComplianceEvidenceMetadata {
            record_id: "ev-ledger-001",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-16T10:00:00Z",
            framework: "CIS",
            framework_version: "8.1",
            control_id: "CIS-7.3",
        },
    )?;
    let env = sign_envelope(SignatureDomain::Evidence, payload, &keys)?;
    assert_eq!(
        emit_patch_compliance_evidence_from_ledger(
            &ledger,
            &LedgerExecutionLookup {
                tenant_id: &t1,
                campaign_id: "camp-ev-ledger",
                campaign_revision: 1,
                content_digest: default_content_digest(),
                endpoint_id: "ep-1",
                idempotency_key: "idem-ev-1",
            },
            &ComplianceEvidenceMetadata {
                record_id: "ev-ledger-001",
                signer_id: &signer,
                policy_revision_digest: &policy_digest,
                collected_at_rfc3339: "2026-12-16T10:00:00Z",
                framework: "CIS",
                framework_version: "8.1",
                control_id: "CIS-7.3",
            },
            &env,
            &auth,
            &crypto,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "execution record not found in ledger",
        })
    );

    // Once recorded in the ledger, emission succeeds and produces valid Evidence 0.2 + OCSF.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-ev-1", 1, state)?;
    }
    let (validated, ocsf, _decision) = emit_patch_compliance_evidence_from_ledger(
        &ledger,
        &LedgerExecutionLookup {
            tenant_id: &t1,
            campaign_id: "camp-ev-ledger",
            campaign_revision: 1,
            content_digest: default_content_digest(),
            endpoint_id: "ep-1",
            idempotency_key: "idem-ev-1",
        },
        &ComplianceEvidenceMetadata {
            record_id: "ev-ledger-001",
            signer_id: &signer,
            policy_revision_digest: &policy_digest,
            collected_at_rfc3339: "2026-12-16T10:00:00Z",
            framework: "CIS",
            framework_version: "8.1",
            control_id: "CIS-7.3",
        },
        &env,
        &auth,
        &crypto,
    )?
    .into_parts();
    assert_eq!(validated.record_id(), "ev-ledger-001");
    assert_eq!(ocsf.manifest.class_uid, Some(2003));
    Ok(())
}

#[test]
fn durable_anchor_generation_advance_partial_offload_and_floor_coverage_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU64, Ordering};

    // Custom anchor whose inner state can advance externally above the ledger's recorded
    // checkpoint and can also simulate an external seal arriving immediately after sealing.
    struct PostSealExtraSealAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        extra_seal_on_next: AtomicU64,
    }
    impl DurableRetiredFloorAnchor for PostSealExtraSealAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<(DurableFloorAnchorCheckpoint, BTreeMap<String, u64>)>, PatchError>
        {
            self.inner.export_tenant_floors(tenant_id)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            let cp = self.inner.seal_reclaimed_floors(tenant_id, entries)?;
            let extra = self.extra_seal_on_next.swap(0, Ordering::SeqCst);
            if extra > 0 {
                let _ = self
                    .inner
                    .seal_reclaimed_floors(tenant_id, &[(String::from("camp-post-seal"), extra)])?;
            }
            Ok(cp)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t1 = tenant();
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(PostSealExtraSealAnchor {
        inner: InMemoryDurableRetiredFloorAnchor::new(),
        extra_seal_on_next: AtomicU64::new(0),
    });

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 4)?
        .with_reclaimed_watermark_limits(2, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // Retire & reclaim two campaigns for the same tenant so tenant_reclaimed_watermark_count == 2.
    for (idx, cid) in [(1u64, "camp-part-a"), (2u64, "camp-part-b")] {
        let mut camp = build_active_campaign_with_params(
            cid,
            idx,
            t1.clone(),
            default_content_digest(),
            &["ep-1"],
        )?;
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-p", 1, state)?;
        }
        let halt_nonce = format!("halt-part-{idx:02}-nonce-0123456789abcd");
        let _ = camp.halt_in_ledger(&mut ledger, 1_200, halt_nonce)?;
        assert_eq!(ledger.prune_retired_campaign(&camp)?, 1);
        archive.insert(t1.clone(), cid, idx);
        assert_eq!(
            ledger.reclaim_archived_retired_markers(&[(t1.clone(), String::from(cid))])?,
            1
        );
    }
    assert_eq!(ledger.reclaimed_watermark_count(), 2);
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 2);

    // Partial offload: offloading 1 of 2 watermarks decrements tenant count to 1 (does not remove key).
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t1.clone(),
            String::from("camp-part-a"),
        )])?,
        1
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 1);
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 1);
    assert_eq!(ledger.durable_floor_anchor_generation(&t1), 1);

    // External anchor checkpoint advance (`actual > expected` with valid continuity) succeeds.
    let cp_gen2 = anchor
        .inner
        .seal_reclaimed_floors(&t1, &[(String::from("camp-external"), 1)])
        .map_err(|e| format!("external seal failed: {e}"))?;
    assert_eq!(cp_gen2.generation, 2);
    // Now anchor checkpoint generation == 2 > ledger expected == 1.
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-part-a")?,
        Some(1)
    );
    // Next offload sees pre-seal gen=2 (> expected 1), seals gen=3, and triggers a concurrent
    // post-seal advance to gen=4 (`confirmed_cp.generation > sealed_cp.generation`).
    anchor.extra_seal_on_next.store(1, Ordering::SeqCst);
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t1.clone(),
            String::from("camp-part-b"),
        )])?,
        1
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 0);
    assert_eq!(ledger.tenant_reclaimed_watermark_count(&t1), 0);
    assert_eq!(ledger.durable_floor_anchor_generation(&t1), 4);
    let cp_gen4 = anchor
        .anchor_checkpoint(&t1)?
        .ok_or("missing gen4 checkpoint")?;
    assert_eq!(cp_gen4.generation, 4);

    // Preflight and persist watermark coverage boundaries when reclaimed quota == 1 and filled.
    let mut tight = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 4)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    // Fill the single reclaimed watermark slot with an unanchored key.
    archive.insert(t1.clone(), "camp-filler", 1);
    assert_eq!(
        tight.effective_retired_revision_high_water_mark(&t1, "camp-filler")?,
        Some(1)
    );
    assert_eq!(tight.reclaimed_watermark_count(), 1);

    // `camp-part-a` has anchored floor 1 and archive hwm 1 (anchored >= hwm): preflight and
    // record_delivery succeed even though in-memory reclaimed quota (1) is completely full.
    let camp_a_rev2 = build_active_campaign_with_params(
        "camp-part-a",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    tight.validate_campaign_capacity(&camp_a_rev2, 1)?;
    let _ = test_record_delivery(
        &mut tight,
        &camp_a_rev2,
        "ep-1",
        "idem-cov-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(tight.reclaimed_watermark_count(), 1);

    // Now raise archive hwm of `camp-part-a` to 2 (> anchored floor 1): preflight MUST reject
    // when reclaimed quota is full, and when room is available, persist_reclaimed_watermark_if_room
    // MUST record the higher floor in memory.
    archive.insert(t1.clone(), "camp-part-a", 2);
    let camp_a_rev3 = build_active_campaign_with_params(
        "camp-part-a",
        3,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    assert_eq!(
        tight.validate_campaign_capacity(&camp_a_rev3, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    let mut roomy = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 4)?
        .with_reclaimed_watermark_limits(2, 2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    // When anchored (1) >= archive hwm (1), record_delivery does NOT insert into reclaimed_watermarks.
    archive.insert(t1.clone(), "camp-part-a", 1);
    let _ = test_record_delivery(
        &mut roomy,
        &camp_a_rev2,
        "ep-1",
        "idem-room-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(roomy.reclaimed_watermark_count(), 0);
    // When archive hwm (2) > anchored (1), record_delivery DOES persist the floor in memory.
    archive.insert(t1.clone(), "camp-part-a", 2);
    let camp_a_rev3_ep2 = build_active_campaign_with_params(
        "camp-part-a",
        3,
        t1.clone(),
        default_content_digest(),
        &["ep-2"],
    )?;
    let _ = test_record_delivery(
        &mut roomy,
        &camp_a_rev3_ep2,
        "ep-2",
        "idem-room-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    assert_eq!(roomy.reclaimed_watermark_count(), 1);

    // `reclaim_archived_retired_markers` with `existing_floor == 0 && anchored_floor >= archived`
    // does not consume an in-memory reclaimed watermark slot.
    let mut anchor_covered = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 4)?
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    // Fill the single reclaimed watermark slot.
    assert_eq!(
        anchor_covered.effective_retired_revision_high_water_mark(&t1, "camp-filler")?,
        Some(1)
    );
    // Retire `camp-cov-only` at rev 2 BEFORE anchoring/archiving it, then seal rev 2 in both
    // archive and durable anchor so `existing_floor == 0 && anchored_floor >= archived` holds
    // while the in-memory reclaimed watermark quota (1) is already full.
    let mut camp_cov = build_active_campaign_with_params(
        "camp-cov-only",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(
            &mut anchor_covered,
            &camp_cov,
            "ep-1",
            "idem-cov-b",
            1,
            state,
        )?;
    }
    let _ = camp_cov.halt_in_ledger(
        &mut anchor_covered,
        1_300,
        String::from("halt-cov-b-9f3a7c1e5b8d20461a9e3c7b"),
    )?;
    assert_eq!(anchor_covered.prune_retired_campaign(&camp_cov)?, 1);
    archive.insert(t1.clone(), "camp-cov-only", 2);
    let cp_gen5 = anchor
        .inner
        .seal_reclaimed_floors(&t1, &[(String::from("camp-cov-only"), 2)])?;
    assert_eq!(cp_gen5.generation, 5);
    assert_eq!(
        anchor_covered
            .reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-cov-only"),)])?,
        1
    );
    assert_eq!(anchor_covered.reclaimed_watermark_count(), 1);

    // `restore_retired_markers` with a configured durable anchor:
    // ahead fails; ancestor succeeds and advances to current head; exact head succeeds.
    let mut cp_ahead = cp_gen5.clone();
    cp_ahead.generation = cp_gen5.generation + 1;
    let mut snap_exact = RetiredMarkersSnapshot::default();
    snap_exact
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp_gen5.clone());
    let mut snap_behind = RetiredMarkersSnapshot::default();
    snap_behind
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp_gen4);
    let mut snap_ahead = RetiredMarkersSnapshot::default();
    snap_ahead
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp_ahead);

    let mut restore_ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        restore_ledger.restore_retired_markers(&snap_ahead),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor regressed below sealed generation",
        })
    );
    assert_eq!(restore_ledger.restore_retired_markers(&snap_behind)?, 0);
    assert_eq!(
        restore_ledger.durable_floor_anchor_generation(&t1),
        cp_gen5.generation
    );
    assert_eq!(
        restore_ledger.durable_floor_anchor_checkpoint(&t1),
        Some(&cp_gen5)
    );
    assert_eq!(restore_ledger.restore_retired_markers(&snap_exact)?, 0);
    assert_eq!(
        restore_ledger.durable_floor_anchor_checkpoint(&t1),
        Some(&cp_gen5)
    );
    Ok(())
}

#[test]
fn durable_floor_anchor_identity_digest_migration_and_in_memory_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x33; 16]);

    // Anchor identity validation boundaries.
    assert!(validate_floor_anchor_id("anchor-primary-01.prod:us_east").is_ok());
    assert_eq!(
        validate_floor_anchor_id(""),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );
    assert_eq!(
        validate_floor_anchor_id("bad id with spaces"),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );
    let max_id = "a".repeat(MAX_FLOOR_ANCHOR_ID_BYTES);
    assert!(validate_floor_anchor_id(&max_id).is_ok());
    let over_id = "a".repeat(MAX_FLOOR_ANCHOR_ID_BYTES + 1);
    assert_eq!(
        validate_floor_anchor_id(&over_id),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );

    // Digest computation rejects invalid campaign IDs and zero floors, and is deterministic.
    let bad_floors = BTreeMap::from([(String::from("camp-zero"), 0u64)]);
    assert_eq!(
        compute_floor_anchor_state_digest(&t1, &bad_floors),
        Err(PatchError::InvalidField { field: "revision" })
    );
    let good_floors = BTreeMap::from([
        (String::from("camp-a"), 2u64),
        (String::from("camp-b"), 5u64),
    ]);
    let d1 = compute_floor_anchor_state_digest(&t1, &good_floors)?;
    let d2 = compute_floor_anchor_state_digest(&t1, &good_floors)?;
    let d_other_tenant = compute_floor_anchor_state_digest(&t2, &good_floors)?;
    assert_eq!(d1, d2);
    assert_ne!(d1, d_other_tenant);
    assert_eq!(
        compute_floor_anchor_history_digest("anchor-a", &t1, 0, None, &d1),
        Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        })
    );
    let h1 = compute_floor_anchor_history_digest("anchor-a", &t1, 1, None, &d1)?;
    let h1_other_anchor = compute_floor_anchor_history_digest("anchor-b", &t1, 1, None, &d1)?;
    assert_ne!(h1, h1_other_anchor);

    // In-memory test-support anchor enforces identity, capacity, and seal batch bounds.
    assert_eq!(
        InMemoryDurableRetiredFloorAnchor::with_limits("", 4, 4).err(),
        Some(PatchError::InvalidField { field: "anchor_id" })
    );
    assert_eq!(
        InMemoryDurableRetiredFloorAnchor::with_limits("ok-anchor", 0, 4).err(),
        Some(PatchError::InvalidField {
            field: "max_entries",
        })
    );
    assert_eq!(
        InMemoryDurableRetiredFloorAnchor::with_limits("ok-anchor", 4, 0).err(),
        Some(PatchError::InvalidField {
            field: "max_entries",
        })
    );
    let bounded = InMemoryDurableRetiredFloorAnchor::with_limits("bounded-anchor", 2, 2)?;
    assert_eq!(bounded.floor_count()?, 0);
    let cp1 = bounded.seal_reclaimed_floors(&t1, &[(String::from("c-1"), 1)])?;
    let cp2 = bounded.seal_reclaimed_floors(&t1, &[(String::from("c-2"), 2)])?;
    assert_eq!(bounded.floor_count()?, 2);
    assert!(bounded.verify_checkpoint_continuity(&t1, &cp1)?);
    assert!(bounded.verify_checkpoint_continuity(&t1, &cp2)?);
    // Distinct new key exceeding max_floors=2 fails closed.
    assert_eq!(
        bounded.seal_reclaimed_floors(&t1, &[(String::from("c-3"), 1)]),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    // Updating existing key c-1 advances generation to 3 and evicts cp1 from history (window=2).
    let cp3 = bounded.seal_reclaimed_floors(&t1, &[(String::from("c-1"), 4)])?;
    assert_eq!(cp3.generation, 3);
    assert!(!bounded.verify_checkpoint_continuity(&t1, &cp1)?);
    assert!(bounded.verify_checkpoint_continuity(&t1, &cp2)?);
    assert!(bounded.verify_checkpoint_continuity(&t1, &cp3)?);
    // Oversized seal batch (> 256) fails closed.
    let oversized: Vec<(String, u64)> = (0..=MAX_IN_MEMORY_ANCHOR_SEAL_BATCH)
        .map(|i| (format!("camp-batch-{i}"), 1))
        .collect();
    assert_eq!(
        bounded.seal_reclaimed_floors(&t1, &oversized),
        Err(PatchError::ExecutionLedgerCapacityExceeded {
            max_entries: MAX_IN_MEMORY_ANCHOR_SEAL_BATCH,
        })
    );

    // Two distinct anchors with identical generation/floors MUST be rejected by
    // `set_durable_floor_anchor` (same-identity replacement only) and MUST succeed via
    // explicit `migrate_durable_floor_anchor`.
    let archive = Arc::new(TestRetiredArchive::new());
    let src_anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-primary",
    )?);
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_limits(4, 4)?
        .with_reclaimed_watermark_limits(4, 4)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&src_anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    for (tenant_cur, cid, rev) in [(&t1, "camp-mig-1", 3u64), (&t2, "camp-mig-2", 5u64)] {
        let mut camp = build_active_campaign_with_params(
            cid,
            rev,
            tenant_cur.clone(),
            default_content_digest(),
            &["ep-1"],
        )?;
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-mig", 1, state)?;
        }
        let _ = camp.halt_in_ledger(
            &mut ledger,
            1_400,
            format!("halt-{cid}-1234567890abcdef1234"),
        )?;
        assert_eq!(ledger.prune_retired_campaign(&camp)?, 1);
        archive.insert(tenant_cur.clone(), cid, rev);
        assert_eq!(
            ledger.reclaim_archived_retired_markers(&[(tenant_cur.clone(), String::from(cid))])?,
            1
        );
        assert_eq!(
            ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
                tenant_cur.clone(),
                String::from(cid),
            )])?,
            1
        );
    }

    // Same-ID replacement with unrelated state (divergent history) fails closed.
    let forged_same_id = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-primary",
    )?);
    let _ = forged_same_id.seal_reclaimed_floors(&t1, &[(String::from("camp-unrelated"), 99)])?;
    assert_eq!(
        ledger.set_durable_floor_anchor(
            Arc::clone(&forged_same_id) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor checkpoint digest mismatch at sealed generation",
        })
    );

    // Distinct anchor_id rejected by set_durable_floor_anchor.
    let dst_anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-secondary",
    )?);
    let _ = dst_anchor.seal_reclaimed_floors(&t1, &[(String::from("camp-mig-1"), 3)])?;
    assert_eq!(
        ledger.set_durable_floor_anchor(
            Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor identity mismatch; use explicit migration",
        })
    );

    // Same anchor_id rejected by migrate_durable_floor_anchor.
    assert_eq!(
        ledger.migrate_durable_floor_anchor(
            Arc::clone(&src_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );

    // Failed migration (destination capacity too small) leaves ledger untouched on src_anchor.
    let tiny_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_limits(
        "anchor-tiny",
        1,
        8,
    )?);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(
            Arc::clone(&tiny_dst) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "destination durable retired floor anchor seal failed during migration",
        })
    );
    assert_eq!(
        ledger
            .durable_floor_anchor_checkpoint(&t1)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-primary")
    );

    // Clean migration to dst_anchor transfers all tenants and atomically cuts over.
    let fresh_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-migrated-v2",
    )?);
    ledger.migrate_durable_floor_anchor(
        Arc::clone(&fresh_dst) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(
        ledger
            .durable_floor_anchor_checkpoint(&t1)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-migrated-v2")
    );
    assert_eq!(
        ledger
            .durable_floor_anchor_checkpoint(&t2)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-migrated-v2")
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t1, "camp-mig-1")?,
        Some(3)
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t2, "camp-mig-2")?,
        Some(5)
    );

    // Replacing retired archive with one missing an anchored floor fails closed.
    let missing_archive = Arc::new(TestRetiredArchive::new());
    missing_archive.insert(t1.clone(), "camp-mig-1", 3);
    // Deliberately omit t2's camp-mig-2.
    assert_eq!(
        ledger.set_retired_campaign_archive(
            Arc::clone(&missing_archive) as Arc<dyn RetiredCampaignArchive>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "replacement retired campaign archive lacks continuity for durably anchored high-water marks",
        })
    );
    Ok(())
}

#[test]
fn activate_in_ledger_rejects_halted_completed_stale_and_unpaused_clones() -> Result<(), PatchError>
{
    let t = tenant();
    let policy = GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 90,
            denominator: 100,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 10,
            denominator: 100,
        }),
        minimum_sample: 1,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("agent-health"),
            max_age_secs: 600,
        }],
    };
    let base_tpl = RingTemplate {
        name: String::from("canary"),
        gate_policy: policy,
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let make_draft = |campaign_id: &str| -> Result<CampaignRevision, PatchError> {
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: campaign_id.to_owned(),
            revision: 1,
            tenant_id: t.clone(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-edge-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![
                RingBuildSpec {
                    template: base_tpl.clone(),
                    wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
                },
                RingBuildSpec {
                    template: RingTemplate {
                        name: String::from("broad"),
                        ..base_tpl.clone()
                    },
                    wave_cohorts: vec![cohort_with_digest(&["ep-2"])?],
                },
            ],
            strict_stop: true,
            now_secs: 1_000,
        })
    };

    let complete_ep = |ledger: &mut EndpointExecutionLedger,
                       camp: &CampaignRevision,
                       ep: &str|
     -> Result<(), PatchError> {
        let ep_epoch = camp.epoch();
        test_record_delivery(
            ledger,
            camp,
            ep,
            ep,
            ep_epoch,
            EndpointExecutionState::Queued,
        )?;
        test_record_delivery(
            ledger,
            camp,
            ep,
            ep,
            ep_epoch,
            EndpointExecutionState::Dispatched,
        )?;
        test_record_delivery(
            ledger,
            camp,
            ep,
            ep,
            ep_epoch,
            EndpointExecutionState::Applying,
        )?;
        test_record_delivery(
            ledger,
            camp,
            ep,
            ep,
            ep_epoch,
            EndpointExecutionState::VerifiedSucceeded,
        )?;
        Ok(())
    };

    // 1. Authoritatively halted campaign cannot be reactivated via stale paused clone.
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp = make_draft("camp-act-halt")?;
    camp.activate_in_ledger(&mut ledger)?;
    camp.pause_in_ledger(&mut ledger, 100, String::from(NONCE_A))?;
    let mut stale_paused = camp.clone();
    camp.halt_in_ledger(&mut ledger, 110, String::from(NONCE_B))?;
    assert_eq!(
        stale_paused.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively halted in execution ledger",
        })
    );

    // 2. Authoritatively completed campaign cannot be reactivated via stale paused clone.
    let mut camp_done = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-act-done"),
        revision: 1,
        tenant_id: t.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-edge-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(None)?,
        ring_specs: vec![RingBuildSpec {
            template: base_tpl.clone(),
            wave_cohorts: vec![cohort_with_digest(&["ep-done"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_done.activate_in_ledger(&mut ledger)?;
    camp_done.pause_in_ledger(&mut ledger, 200, String::from(NONCE_A))?;
    let mut stale_done_clone = camp_done.clone();
    camp_done.activate_in_ledger(&mut ledger)?;
    complete_ep(&mut ledger, &camp_done, "ep-done")?;
    let sig_t1 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let soak = camp_done.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &sig_t1,
        &BTreeMap::new(),
        NONCE_B,
    )?;
    assert!(matches!(soak.decision, GateDecision::Soaking { .. }));
    let sig_t2 = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_060,
    }];
    let prom = camp_done.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_060,
        &sig_t2,
        &BTreeMap::new(),
        NONCE_C,
    )?;
    assert!(matches!(prom.decision, GateDecision::Promote { .. }));
    assert_eq!(camp_done.state(), CampaignState::Completed);
    assert_eq!(
        stale_done_clone.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );
    assert_eq!(
        stale_done_clone.issue_or_renew_lease_in_ledger(
            &mut ledger,
            "ep-1",
            stale_done_clone.epoch(),
            5_000,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively completed in execution ledger",
        })
    );

    // 3. Stale epoch, unpaused ledger, stale evaluation version, and stale progress checks.
    let mut camp_stale = make_draft("camp-act-stale")?;
    camp_stale.activate_in_ledger(&mut ledger)?;
    camp_stale.pause_in_ledger(&mut ledger, 300, String::from(NONCE_A))?;
    let mut older_epoch_paused = camp_stale.clone();
    camp_stale.activate_in_ledger(&mut ledger)?;
    camp_stale.pause_in_ledger(&mut ledger, 310, String::from(NONCE_B))?;
    assert_eq!(
        older_epoch_paused.activate_in_ledger(&mut ledger),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: camp_stale.epoch(),
            presented_epoch: older_epoch_paused.epoch(),
        })
    );

    let mut camp_eval = make_draft("camp-act-eval")?;
    camp_eval.activate_in_ledger(&mut ledger)?;
    // Unpaused in ledger while clone is locally paused at the same epoch.
    let mut unpaused_clone = camp_eval.clone();
    let _ = unpaused_clone.pause(400, String::from(NONCE_A));
    // Rewind clone epoch? pause() bumps epoch, so instead pause_in_ledger then activate_in_ledger:
    // Better: pause_in_ledger -> clone -> activate_in_ledger (epoch stays equal! activate does NOT bump epoch!).
    let mut camp_unpaused = make_draft("camp-act-unpaused")?;
    camp_unpaused.activate_in_ledger(&mut ledger)?;
    camp_unpaused.pause_in_ledger(&mut ledger, 400, String::from(NONCE_A))?;
    let mut paused_clone = camp_unpaused.clone();
    camp_unpaused.activate_in_ledger(&mut ledger)?;
    assert_eq!(
        paused_clone.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is not authoritatively paused in execution ledger",
        })
    );

    // Bump evaluation_version via Soaking observation at the SAME epoch -> stale evaluation version!
    complete_ep(&mut ledger, &camp_unpaused, "ep-1")?;
    let soak2 = camp_unpaused.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &sig_t1,
        &BTreeMap::new(),
        NONCE_B,
    )?;
    assert!(matches!(soak2.decision, GateDecision::Soaking { .. }));
    assert_eq!(
        paused_clone.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision gate evaluation version is stale relative to execution ledger",
        })
    );

    // Advance camp_unpaused to ring 1 at the SAME epoch -> stale progress tuple!
    let prom2 = camp_unpaused.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_060,
        &sig_t2,
        &BTreeMap::new(),
        NONCE_C,
    )?;
    assert!(matches!(prom2.decision, GateDecision::Promote { .. }));
    assert_eq!(
        paused_clone.activate_in_ledger(&mut ledger),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision progress state is stale relative to execution ledger",
        })
    );
    let _ = (camp_eval, unpaused_clone);
    Ok(())
}

#[derive(Clone, Default)]
struct AnchorFaults {
    override_anchor_id: Option<String>,
    fail_checkpoint: bool,
    corrupt_checkpoint_id: bool,
    fail_continuity: bool,
    force_continuity_false: bool,
    fail_continuity_on_call: Option<usize>,
    force_continuity_false_on_call: Option<usize>,
    fail_anchored_floor: bool,
    return_zero_floor: bool,
    return_none_floor: bool,
    fail_export: bool,
    export_none: bool,
    export_empty_map: bool,
    export_bad_cp_id: bool,
    export_regress_gen: bool,
    export_bad_cp_digest: bool,
    export_invalid_floor_zero: bool,
    export_tamper_state_digest: bool,
    export_drop_campaign: Option<String>,
    fail_seal: bool,
    seal_non_monotonic: bool,
    seal_same_gen: bool,
    seal_bad_anchor_id: bool,
}

struct FaultyDurableFloorAnchor {
    inner: InMemoryDurableRetiredFloorAnchor,
    faults: std::sync::Mutex<AnchorFaults>,
    continuity_calls: std::sync::atomic::AtomicUsize,
}

impl FaultyDurableFloorAnchor {
    fn new(anchor_id: &str) -> Result<Self, PatchError> {
        Ok(Self {
            inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(anchor_id)?,
            faults: std::sync::Mutex::new(AnchorFaults::default()),
            continuity_calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn set_faults(&self, faults: AnchorFaults) {
        self.continuity_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut guard) = self.faults.lock() {
            *guard = faults;
        }
    }

    fn current_faults(&self) -> AnchorFaults {
        self.faults
            .lock()
            .map_or_else(|_| AnchorFaults::default(), |g| g.clone())
    }
}

impl DurableRetiredFloorAnchor for FaultyDurableFloorAnchor {
    fn anchor_id(&self) -> &str {
        if let Ok(guard) = self.faults.lock()
            && guard.override_anchor_id.is_some()
        {
            return " bad-anchor";
        }
        self.inner.anchor_id()
    }

    fn anchor_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
        let f = self.current_faults();
        if f.fail_checkpoint {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "injected checkpoint error",
            });
        }
        let mut cp = self.inner.anchor_checkpoint(tenant_id)?;
        if f.corrupt_checkpoint_id
            && let Some(ref mut c) = cp
        {
            c.anchor_id = String::from("wrong-anchor");
        }
        Ok(cp)
    }

    fn verify_checkpoint_continuity(
        &self,
        tenant_id: &TenantId,
        expected: &DurableFloorAnchorCheckpoint,
    ) -> Result<bool, PatchError> {
        let call_idx = self
            .continuity_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let f = self.current_faults();
        if f.fail_continuity || f.fail_continuity_on_call == Some(call_idx) {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "injected continuity error",
            });
        }
        if f.force_continuity_false || f.force_continuity_false_on_call == Some(call_idx) {
            return Ok(false);
        }
        self.inner.verify_checkpoint_continuity(tenant_id, expected)
    }

    fn anchored_floor(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        let f = self.current_faults();
        if f.fail_anchored_floor {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "injected floor lookup error",
            });
        }
        if f.return_zero_floor {
            return Ok(Some(0));
        }
        if f.return_none_floor {
            return Ok(None);
        }
        self.inner.anchored_floor(tenant_id, campaign_id)
    }

    fn export_tenant_floors(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<ExportedTenantFloors>, PatchError> {
        let f = self.current_faults();
        if f.fail_export {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "injected export error",
            });
        }
        if f.export_none {
            return Ok(None);
        }
        let Some((mut cp, mut floors)) = self.inner.export_tenant_floors(tenant_id)? else {
            return Ok(None);
        };
        if f.export_empty_map {
            floors.clear();
            cp.floors_state_digest = compute_floor_anchor_state_digest(tenant_id, &floors)?;
        }
        if f.export_bad_cp_id {
            cp.anchor_id = String::from("wrong-export-anchor");
        }
        if f.export_regress_gen {
            cp.generation = 1;
        }
        if f.export_bad_cp_digest {
            cp.history_digest = Sha256Digest::from_bytes([0xde; 32]);
        }
        if f.export_invalid_floor_zero {
            floors.insert(String::from("camp-zero"), 0);
        }
        if f.export_tamper_state_digest {
            floors.insert(String::from("camp-extra"), 999);
        }
        if let Some(drop_key) = f.export_drop_campaign {
            floors.remove(&drop_key);
            cp.floors_state_digest = compute_floor_anchor_state_digest(tenant_id, &floors)?;
        }
        Ok(Some((cp, floors)))
    }

    fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
        self.inner.list_sealed_tenants()
    }

    fn seal_reclaimed_floors(
        &self,
        tenant_id: &TenantId,
        entries: &[(String, u64)],
    ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
        let f = self.current_faults();
        if f.fail_seal {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "injected seal error",
            });
        }
        let mut cp = self.inner.seal_reclaimed_floors(tenant_id, entries)?;
        if f.seal_non_monotonic {
            cp.generation = 0;
        }
        if f.seal_same_gen {
            cp.generation = cp.generation.saturating_sub(1).max(1);
        }
        if f.seal_bad_anchor_id {
            cp.anchor_id = String::from("wrong-sealed-anchor");
        }
        Ok(cp)
    }

    fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
        self.inner.migration_fence_state()
    }

    fn begin_migration_fence(
        &self,
        destination_anchor_id: &str,
    ) -> Result<FloorAnchorMigrationFence, PatchError> {
        self.inner.begin_migration_fence(destination_anchor_id)
    }

    fn commit_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError> {
        self.inner.commit_migration_fence(fence)
    }

    fn abort_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError> {
        self.inner.abort_migration_fence(fence)
    }
}

#[test]
fn durable_floor_anchor_fault_injection_and_boundary_coverage() -> Result<(), PatchError> {
    let t = tenant();

    // 1. compute_floor_anchor_state_digest and InMemoryDurableRetiredFloorAnchor boundary checks.
    assert_eq!(
        compute_floor_anchor_state_digest(&t, &BTreeMap::from([(String::from(" bad"), 1)])),
        Err(PatchError::InvalidField {
            field: "campaign_id",
        })
    );
    assert_eq!(
        compute_floor_anchor_state_digest(&t, &BTreeMap::from([(String::from("camp-1"), 0)])),
        Err(PatchError::InvalidField { field: "revision" })
    );
    let dummy_state_digest = Sha256Digest::from_bytes([0x11; 32]);
    assert_eq!(
        compute_floor_anchor_history_digest("a-1", &t, 2, None, &dummy_state_digest),
        Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        })
    );
    assert_eq!(
        compute_floor_anchor_history_digest(
            "a-1",
            &t,
            1,
            Some(&dummy_state_digest),
            &dummy_state_digest,
        ),
        Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        })
    );
    assert_eq!(
        compute_floor_anchor_history_digest("a-1", &t, 0, None, &dummy_state_digest),
        Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        })
    );

    let default_anchor = InMemoryDurableRetiredFloorAnchor::default();
    assert_eq!(default_anchor.anchor_id(), "in-memory-test-anchor");
    assert_eq!(default_anchor.export_tenant_floors(&t)?, None);
    assert_eq!(
        InMemoryDurableRetiredFloorAnchor::with_limits("a-1", 0, 1).err(),
        Some(PatchError::InvalidField {
            field: "max_entries",
        })
    );
    assert_eq!(
        InMemoryDurableRetiredFloorAnchor::with_limits("a-1", 1, 0).err(),
        Some(PatchError::InvalidField {
            field: "max_entries",
        })
    );
    assert_eq!(
        default_anchor.seal_reclaimed_floors(&t, &[]),
        Err(PatchError::InvalidField {
            field: "reclaimed_watermarks",
        })
    );
    assert_eq!(
        default_anchor.seal_reclaimed_floors(&t, &[(String::from("camp-1"), 0)]),
        Err(PatchError::InvalidField { field: "revision" })
    );
    let exact_batch: Vec<(String, u64)> =
        (0..256).map(|i| (format!("camp-exact-{i}"), 1)).collect();
    assert!(
        default_anchor
            .seal_reclaimed_floors(&t, &exact_batch)
            .is_ok()
    );
    let oversized: Vec<(String, u64)> = (0..257).map(|i| (format!("camp-over-{i}"), 1)).collect();
    assert!(matches!(
        default_anchor.seal_reclaimed_floors(&t, &oversized),
        Err(PatchError::ExecutionLedgerCapacityExceeded { .. })
    ));

    // Coalesce duplicate entries to max and exercise bounded history eviction.
    let small_hist = InMemoryDurableRetiredFloorAnchor::with_limits("hist-anchor", 16, 2)?;
    let cp1 = small_hist.seal_reclaimed_floors(
        &t,
        &[(String::from("camp-dup"), 2), (String::from("camp-dup"), 5)],
    )?;
    assert_eq!(small_hist.anchored_floor(&t, "camp-dup")?, Some(5));
    let _cp2 = small_hist.seal_reclaimed_floors(&t, &[(String::from("camp-dup"), 6)])?;
    let cp3 = small_hist.seal_reclaimed_floors(&t, &[(String::from("camp-dup"), 7)])?;
    assert!(!small_hist.verify_checkpoint_continuity(&t, &cp1)?);
    assert!(small_hist.verify_checkpoint_continuity(&t, &cp3)?);
    let mut wrong_id_cp = cp3;
    wrong_id_cp.anchor_id = String::from("other-anchor");
    assert!(!small_hist.verify_checkpoint_continuity(&t, &wrong_id_cp)?);

    // 2. Empty-checkpoints migration shortcut & no-op offload paths.
    let mut empty_ledger = EndpointExecutionLedger::new();
    let dst_empty = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "empty-dst",
    )?);
    empty_ledger.migrate_durable_floor_anchor(
        Arc::clone(&dst_empty) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(
        empty_ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("unknown-campaign"),
        )])?,
        0
    );

    // 3. Fault injection on offload (unsealed tenant), checkpoint/export verification, and archive swap.
    let archive = Arc::new(TestRetiredArchive::new());
    let faulty = Arc::new(FaultyDurableFloorAnchor::new("faulty-primary")?);
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&faulty) as Arc<dyn DurableRetiredFloorAnchor>)?;

    let mut c1 = build_active_campaign_with_params(
        "camp-f-1",
        3,
        t.clone(),
        default_content_digest(),
        &["ep-f-1"],
    )?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &c1, "ep-f-1", "idem-f-1", 1, state)?;
    }
    let _ = c1.halt_in_ledger(&mut ledger, 1_400, String::from(NONCE_D))?;
    assert_eq!(ledger.prune_retired_campaign(&c1)?, 1);
    archive.insert(t.clone(), "camp-f-1", 3);
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-f-1"))])?,
        1
    );

    // Offload error paths on an unsealed tenant.
    faulty.set_faults(AnchorFaults {
        override_anchor_id: Some(String::from(" bad")),
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    faulty.set_faults(AnchorFaults {
        fail_checkpoint: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Pre-seed faulty inner anchor with a checkpoint whose anchor_id will be corrupted on read.
    let _ = faulty
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-pre"), 1)])?;
    faulty.set_faults(AnchorFaults {
        corrupt_checkpoint_id: true,
        ..AnchorFaults::default()
    });
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
        })
    );

    faulty.set_faults(AnchorFaults {
        fail_seal: true,
        ..AnchorFaults::default()
    });
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor seal failed",
        })
    );

    for seal_fault in [
        AnchorFaults {
            seal_non_monotonic: true,
            ..AnchorFaults::default()
        },
        AnchorFaults {
            seal_same_gen: true,
            ..AnchorFaults::default()
        },
        AnchorFaults {
            seal_bad_anchor_id: true,
            ..AnchorFaults::default()
        },
    ] {
        faulty.set_faults(seal_fault);
        assert_eq!(
            ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
                t.clone(),
                String::from("camp-f-1"),
            )]),
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor failed to advance tenant checkpoint monotonically",
            })
        );
    }

    faulty.set_faults(AnchorFaults {
        fail_continuity: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    faulty.set_faults(AnchorFaults {
        force_continuity_false: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    faulty.set_faults(AnchorFaults {
        fail_anchored_floor: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    faulty.set_faults(AnchorFaults {
        return_none_floor: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1")
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Clean offload succeeds.
    faulty.set_faults(AnchorFaults::default());
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-f-1"),
        )])?,
        1
    );

    // read_durable_anchored_floor error and zero-floor rejection via effective_retired_revision_high_water_mark.
    faulty.set_faults(AnchorFaults {
        fail_anchored_floor: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-f-1"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    faulty.set_faults(AnchorFaults {
        return_zero_floor: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-f-1"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // verify_anchor_against_expected_checkpoint fault branches via effective_retired_revision_high_water_mark.
    for (fault, expected_reason) in [
        (
            AnchorFaults {
                override_anchor_id: Some(String::from(" bad")),
                ..AnchorFaults::default()
            },
            "durable retired floor anchor reported invalid anchor identity",
        ),
        (
            AnchorFaults {
                fail_checkpoint: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor checkpoint lookup failed",
        ),
        (
            AnchorFaults {
                corrupt_checkpoint_id: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor reported invalid or mismatched checkpoint",
        ),
        (
            AnchorFaults {
                fail_continuity: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor continuity verification failed",
        ),
        (
            AnchorFaults {
                force_continuity_false: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor failed checkpoint continuity proof",
        ),
    ] {
        faulty.set_faults(fault);
        assert_eq!(
            ledger.effective_retired_revision_high_water_mark(&t, "camp-f-1"),
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: expected_reason,
            })
        );
    }

    // verify_exported_tenant_floors fault branches via set_retired_campaign_archive.
    let ok_archive = Arc::new(TestRetiredArchive::new());
    ok_archive.insert(t.clone(), "camp-f-1", 3);
    ok_archive.insert(t.clone(), "camp-pre", 1);
    for (fault, expected_reason) in [
        (
            AnchorFaults {
                fail_export: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor export failed",
        ),
        (
            AnchorFaults {
                export_none: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor missing exported floors for sealed tenant",
        ),
        (
            AnchorFaults {
                export_bad_cp_id: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported invalid or mismatched checkpoint",
        ),
        (
            AnchorFaults {
                export_regress_gen: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported checkpoint regressed below sealed generation",
        ),
        (
            AnchorFaults {
                export_bad_cp_digest: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported checkpoint digest mismatch",
        ),
        (
            AnchorFaults {
                fail_continuity_on_call: Some(2),
                ..AnchorFaults::default()
            },
            "durable retired floor anchor export continuity verification failed",
        ),
        (
            AnchorFaults {
                force_continuity_false_on_call: Some(2),
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported state failed checkpoint continuity proof",
        ),
        (
            AnchorFaults {
                export_invalid_floor_zero: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported invalid floor entries",
        ),
        (
            AnchorFaults {
                export_tamper_state_digest: true,
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported floor state digest mismatch",
        ),
    ] {
        faulty.set_faults(fault);
        assert_eq!(
            ledger.set_retired_campaign_archive(
                Arc::clone(&ok_archive) as Arc<dyn RetiredCampaignArchive>
            ),
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: expected_reason,
            })
        );
    }

    // Replacement retired archive lookup error while anchored floors exist.
    faulty.set_faults(AnchorFaults::default());
    let failing_archive = Arc::new(TestRetiredArchive::new());
    failing_archive.set_fail(true);
    assert!(matches!(
        ledger.set_retired_campaign_archive(
            Arc::clone(&failing_archive) as Arc<dyn RetiredCampaignArchive>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // set_durable_floor_anchor rejects a same-ID replacement that drops a sealed floor.
    let Some(expected_cp) = ledger.durable_floor_anchor_checkpoint(&t).cloned() else {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "expected checkpoint missing",
        });
    };
    let dropping_same_id = Arc::new(FaultyDurableFloorAnchor::new("faulty-primary")?);
    let _ = dropping_same_id
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-pre"), 1)])?;
    let _ = dropping_same_id
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-f-1"), 3)])?;
    // Advance replacement checkpoint to match history only by reusing faulty itself with drop fault on a clone:
    // Use faulty as replacement while temporarily dropping camp-f-1 from export would fail state digest unless
    // we advance generation. Advance inner by one generation while dropping camp-f-1 in export (with recomputed digest).
    let _ = faulty
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-f-1"), 3)])?;
    let replacement_dropper = Arc::new(FaultyDurableFloorAnchor::new("faulty-primary")?);
    let _ = replacement_dropper;
    // Simpler: test set_durable_floor_anchor using a wrapper that delegates to `faulty.inner`
    // and drops `camp-f-1` from its exported floor map (recomputing state digest so export passes,
    // triggering the explicit per-key floor regression check against `current_anchor`).
    faulty.set_faults(AnchorFaults {
        export_drop_campaign: Some(String::from("camp-f-1")),
        ..AnchorFaults::default()
    });
    // Wait: current_anchor is `faulty` too; to make current_anchor keep `camp-f-1` while replacement drops it,
    // restore a fresh ledger holding `expected_cp` without an attached current anchor first to exercise
    // migrate without current anchor, then attach a clean source anchor.
    faulty.set_faults(AnchorFaults::default());
    let snap = ledger.export_retired_markers()?;
    let mut detached_ledger = EndpointExecutionLedger::new();
    detached_ledger.restore_retired_markers(&snap)?;
    let dst_anchor = Arc::new(FaultyDurableFloorAnchor::new("faulty-dst")?);
    assert_eq!(
        detached_ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "current durable retired floor anchor required before migration",
        })
    );

    // Migration fault paths on source and destination.
    faulty.set_faults(AnchorFaults {
        export_empty_map: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    faulty.set_faults(AnchorFaults::default());
    // Pre-seed dst_anchor so running_cp is Some(...) during migration.
    let _ = dst_anchor
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-dst-pre"), 1)])?;
    for (dst_fault, expected_reason) in [
        (
            AnchorFaults {
                fail_checkpoint: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor checkpoint lookup failed",
        ),
        (
            AnchorFaults {
                corrupt_checkpoint_id: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor reported invalid checkpoint",
        ),
        (
            AnchorFaults {
                seal_non_monotonic: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor failed to advance checkpoint monotonically",
        ),
        (
            AnchorFaults {
                seal_same_gen: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor failed to advance checkpoint monotonically",
        ),
        (
            AnchorFaults {
                seal_bad_anchor_id: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor failed to advance checkpoint monotonically",
        ),
        (
            AnchorFaults {
                fail_continuity: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor continuity check failed during migration",
        ),
        (
            AnchorFaults {
                force_continuity_false: true,
                ..AnchorFaults::default()
            },
            "destination durable retired floor anchor broke checkpoint continuity during migration",
        ),
        (
            AnchorFaults {
                export_drop_campaign: Some(String::from("camp-f-1")),
                ..AnchorFaults::default()
            },
            "durable retired floor anchor exported checkpoint digest mismatch",
        ),
    ] {
        dst_anchor.set_faults(dst_fault);
        assert_eq!(
            ledger.migrate_durable_floor_anchor(
                Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
            ),
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: expected_reason,
            })
        );
    }

    // Restore conflict & idempotence branches on a detached ledger (no attached anchor).
    assert_eq!(detached_ledger.restore_retired_markers(&snap)?, 0);
    let mut bad_id_snap = snap.clone();
    if let Some(cp) = bad_id_snap.durable_floor_anchor_checkpoints.get_mut(&t) {
        cp.anchor_id = String::from("other-anchor-id");
    }
    assert_eq!(
        detached_ledger.restore_retired_markers(&bad_id_snap),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "restored durable retired floor anchor identity conflicts with existing ledger checkpoint",
        })
    );
    let mut bad_digest_snap = snap.clone();
    if let Some(cp) = bad_digest_snap.durable_floor_anchor_checkpoints.get_mut(&t) {
        cp.history_digest = Sha256Digest::from_bytes([0xcd; 32]);
    }
    assert_eq!(
        detached_ledger.restore_retired_markers(&bad_digest_snap),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "restored durable retired floor anchor checkpoint diverges at equal generation",
        })
    );
    let mut forged_succ_snap = snap.clone();
    if let Some(cp) = forged_succ_snap
        .durable_floor_anchor_checkpoints
        .get_mut(&t)
    {
        cp.generation = cp.generation.saturating_add(1);
    }
    assert_eq!(
        detached_ledger.restore_retired_markers(&forged_succ_snap),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor successor history digest mismatch",
        })
    );
    let mut higher_gen_snap = snap.clone();
    if let Some(cp) = higher_gen_snap.durable_floor_anchor_checkpoints.get_mut(&t) {
        let prev_history = cp.history_digest;
        cp.generation = cp.generation.saturating_add(1);
        cp.history_digest = compute_floor_anchor_history_digest(
            &cp.anchor_id,
            &t,
            cp.generation,
            Some(&prev_history),
            &cp.floors_state_digest,
        )?;
    }
    assert_eq!(
        detached_ledger.restore_retired_markers(&higher_gen_snap),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot reconcile distinct durable retired floor anchor checkpoints without an attached anchor",
        })
    );

    // Same-ID replacement that drops a sealed floor fails closed against current_anchor floors.
    struct DroppingReplacementAnchor {
        inner: Arc<FaultyDurableFloorAnchor>,
        drop_key: String,
    }
    impl DurableRetiredFloorAnchor for DroppingReplacementAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            let Some((mut cp, mut floors)) = self.inner.export_tenant_floors(tenant_id)? else {
                return Ok(None);
            };
            let prev_history = cp.history_digest;
            floors.remove(&self.drop_key);
            cp.generation = cp.generation.saturating_add(1);
            cp.floors_state_digest = compute_floor_anchor_state_digest(tenant_id, &floors)?;
            cp.history_digest = compute_floor_anchor_history_digest(
                &cp.anchor_id,
                tenant_id,
                cp.generation,
                Some(&prev_history),
                &cp.floors_state_digest,
            )?;
            Ok(Some((cp, floors)))
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }
    let dropping_rep = Arc::new(DroppingReplacementAnchor {
        inner: Arc::clone(&faulty),
        drop_key: String::from("camp-f-1"),
    });
    assert_eq!(
        ledger.set_durable_floor_anchor(
            Arc::clone(&dropping_rep) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "replacement durable retired floor anchor dropped or regressed a sealed floor",
        })
    );
    // Valid same-ID replacement preserving every sealed floor (`new_floor == cur_floor`) succeeds.
    ledger.set_durable_floor_anchor(Arc::clone(&faulty) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // Exact boundary enforcement in persist_reclaimed_watermark_if_room (per-tenant vs global caps).
    let mut cap_ledger = EndpointExecutionLedger::new().with_reclaimed_watermark_limits(2, 1)?;
    let t_cap_a = TenantId::from_bytes([0x61; 16]);
    let t_cap_b = TenantId::from_bytes([0x62; 16]);
    let t_cap_c = TenantId::from_bytes([0x63; 16]);
    assert_eq!(
        cap_ledger.persist_reclaimed_watermark_if_room(&t_cap_a, "camp-a-1", Some(2)),
        WatermarkPersistenceOutcome::PersistedLocally
    );
    assert_eq!(cap_ledger.reclaimed_watermark_count(), 1);
    assert_eq!(cap_ledger.deferred_watermark_observations(), 0);
    // Per-tenant cap reached (1/1) while global still has room (1/2): must NOT insert.
    assert_eq!(
        cap_ledger.persist_reclaimed_watermark_if_room(&t_cap_a, "camp-a-2", Some(2)),
        WatermarkPersistenceOutcome::DeferredCapacityExhausted
    );
    assert_eq!(cap_ledger.reclaimed_watermark_count(), 1);
    assert_eq!(cap_ledger.deferred_watermark_observations(), 1);
    assert_eq!(
        cap_ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredCapacityExhausted
    );
    // Second tenant fills global cap (2/2).
    assert_eq!(
        cap_ledger.persist_reclaimed_watermark_if_room(&t_cap_b, "camp-b-1", Some(2)),
        WatermarkPersistenceOutcome::PersistedLocally
    );
    assert_eq!(cap_ledger.reclaimed_watermark_count(), 2);
    // Third tenant has per-tenant room (0/1) while global cap is reached (2/2): must NOT insert.
    assert_eq!(
        cap_ledger.persist_reclaimed_watermark_if_room(&t_cap_c, "camp-c-1", Some(2)),
        WatermarkPersistenceOutcome::DeferredCapacityExhausted
    );
    assert_eq!(cap_ledger.reclaimed_watermark_count(), 2);
    assert_eq!(cap_ledger.deferred_watermark_observations(), 2);

    // Clean migration onto pre-seeded dst_anchor succeeds (exercises running_cp = Some continuity branch).
    dst_anchor.set_faults(AnchorFaults::default());
    ledger.migrate_durable_floor_anchor(
        Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(
        ledger
            .durable_floor_anchor_checkpoint(&t)
            .map(|cp| cp.anchor_id.as_str()),
        Some("faulty-dst")
    );
    let _ = expected_cp;
    Ok(())
}

#[test]
fn reclaim_covered_retired_revisions_persists_continuity_floor_and_fails_closed_on_quota()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x66; 16]);
    let digest = Sha256Digest::from_bytes([0x16; 32]);
    let archive = Arc::new(TestRetiredArchive::new());

    // 1. Reclaiming covered retired revisions persists a reclaimed-watermark continuity floor so
    //    subsequent archive loss/truncation fails closed instead of silently accepting stale replay.
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    let c1 =
        build_active_campaign_with_params("camp-reclaim-floor", 1, t.clone(), digest, &["ep-1"])?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &c1, "ep-1", "idem-rec-1", 1, state)?;
    }

    // Archive records the retired high-water mark externally without an in-memory retired marker.
    archive.insert(t.clone(), "camp-reclaim-floor", 1);
    assert_eq!(
        ledger.reclaim_covered_retired_revisions(&t, "camp-reclaim-floor")?,
        1
    );
    assert_eq!(ledger.reclaimed_watermark_count(), 1);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-reclaim-floor")?,
        Some(1)
    );

    // Archive now suffers data loss / truncation for camp-reclaim-floor.
    archive.remove(&t, "camp-reclaim-floor");
    let stale_replay =
        build_active_campaign_with_params("camp-reclaim-floor", 1, t.clone(), digest, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &stale_replay,
            "ep-1",
            "idem-rec-stale",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );

    // 2. When reclaimed-watermark quota is exhausted, reclaim_covered_retired_revisions fails
    //    closed BEFORE dropping execution records or durable completion locks.
    let mut tight_ledger = EndpointExecutionLedger::new()
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    // Occupy the single reclaimed-watermark slot with another campaign.
    archive.insert(t.clone(), "camp-slot-holder", 2);
    tight_ledger.record_retired_revision_high_water_mark(t.clone(), "camp-slot-holder", 2)?;
    assert_eq!(
        tight_ledger
            .reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-slot-holder"),)])?,
        1
    );

    let c2 =
        build_active_campaign_with_params("camp-quota-blocked", 1, t.clone(), digest, &["ep-1"])?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut tight_ledger, &c2, "ep-1", "idem-rec-2", 1, state)?;
    }
    archive.insert(t.clone(), "camp-quota-blocked", 1);

    assert_eq!(
        tight_ledger.reclaim_covered_retired_revisions(&t, "camp-quota-blocked"),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    // Durable completion lock and execution records MUST remain intact after failed reclaim.
    let replay_same_ep =
        build_active_campaign_with_params("camp-quota-blocked", 1, t.clone(), digest, &["ep-1"])?;
    // Even if archive drops the entry, the preserved completion lock still rejects re-execution.
    archive.remove(&t, "camp-quota-blocked");
    assert_eq!(
        test_record_delivery(
            &mut tight_ledger,
            &replay_same_ep,
            "ep-1",
            "idem-rec-2-replay",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::EndpointExecutionAlreadyCompleted {
            endpoint_id: String::from("ep-1"),
        })
    );
    Ok(())
}

#[test]
fn durable_anchor_rejects_forged_digests_dishonest_point_reads_and_accepts_multistep_gap()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x67; 16]);
    let digest = Sha256Digest::from_bytes([0x17; 32]);

    struct CustomBehaviorAnchor {
        id: String,
        inner: InMemoryDurableRetiredFloorAnchor,
        forge_genesis_history: std::sync::atomic::AtomicBool,
        forge_successor_history: std::sync::atomic::AtomicBool,
        lie_anchored_floor: std::sync::Mutex<Option<Option<u64>>>,
        force_none_checkpoint: std::sync::atomic::AtomicBool,
        spoof_checkpoint_anchor_id: std::sync::atomic::AtomicBool,
    }
    impl CustomBehaviorAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                id: String::from(id),
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                forge_genesis_history: std::sync::atomic::AtomicBool::new(false),
                forge_successor_history: std::sync::atomic::AtomicBool::new(false),
                lie_anchored_floor: std::sync::Mutex::new(None),
                force_none_checkpoint: std::sync::atomic::AtomicBool::new(false),
                spoof_checkpoint_anchor_id: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }
    impl DurableRetiredFloorAnchor for CustomBehaviorAnchor {
        fn anchor_id(&self) -> &str {
            &self.id
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if self
                .force_none_checkpoint
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(None);
            }
            let Some(mut cp) = self.inner.anchor_checkpoint(tenant_id)? else {
                return Ok(None);
            };
            if self
                .forge_genesis_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation == 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xDE; 32]);
            }
            if self
                .forge_successor_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation > 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xAD; 32]);
            }
            if self
                .spoof_checkpoint_anchor_id
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                cp.anchor_id = String::from("mismatched-anchor-id");
            }
            Ok(Some(cp))
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            if self
                .forge_genesis_history
                .load(std::sync::atomic::Ordering::SeqCst)
                || self
                    .forge_successor_history
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                // Dishonest anchor self-attests continuity=true even with forged history_digest.
                return Ok(true);
            }
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            if let Ok(guard) = self.lie_anchored_floor.lock()
                && let Some(override_val) = *guard
            {
                return Ok(override_val);
            }
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            let Some((mut cp, floors)) = self.inner.export_tenant_floors(tenant_id)? else {
                return Ok(None);
            };
            if self
                .forge_genesis_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation == 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xDE; 32]);
            }
            if self
                .forge_successor_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation > 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xAD; 32]);
            }
            Ok(Some((cp, floors)))
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            let mut cp = self.inner.seal_reclaimed_floors(tenant_id, entries)?;
            if self
                .forge_genesis_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation == 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xDE; 32]);
            }
            if self
                .forge_successor_history
                .load(std::sync::atomic::Ordering::SeqCst)
                && cp.generation > 1
            {
                cp.history_digest = Sha256Digest::from_bytes([0xAD; 32]);
            }
            Ok(cp)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    // 1. Forged genesis history_digest (generation == 1) is rejected on offload even if the
    //    dishonest anchor claims continuity=true.
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t.clone(), "camp-a", 2);
    archive.insert(t.clone(), "camp-b", 3);
    let anchor = Arc::new(CustomBehaviorAnchor::new("anchor-check")?);
    anchor
        .forge_genesis_history
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-a", 2)?;
    let _ = ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-a"))])?;
    assert_eq!(
        ledger
            .offload_reclaimed_watermarks_to_durable_anchor(&[
                (t.clone(), String::from("camp-a"),)
            ]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor genesis history digest mismatch",
        })
    );

    // Also rejected on restore_retired_markers even without an attached anchor.
    let mut forged_genesis_snap = RetiredMarkersSnapshot::default();
    let genesis_floors = BTreeMap::from([(String::from("camp-a"), 2u64)]);
    let genesis_state_digest = compute_floor_anchor_state_digest(&t, &genesis_floors)?;
    forged_genesis_snap.durable_floor_anchor_checkpoints.insert(
        t.clone(),
        DurableFloorAnchorCheckpoint {
            anchor_id: String::from("anchor-check"),
            generation: 1,
            floors_state_digest: genesis_state_digest,
            history_digest: Sha256Digest::from_bytes([0xDE; 32]),
        },
    );
    let mut fresh = EndpointExecutionLedger::new();
    assert_eq!(
        fresh.restore_retired_markers(&forged_genesis_snap),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor genesis history digest mismatch",
        })
    );

    // 2. Honest genesis offload succeeds; dishonest anchored_floor disagreeing with
    //    floors_state_digest-verified export fails closed on offload AND runtime lookup.
    let anchor2 = Arc::new(CustomBehaviorAnchor::new("anchor-honest")?);
    let mut ledger2 = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor2) as Arc<dyn DurableRetiredFloorAnchor>)?;
    ledger2.record_retired_revision_high_water_mark(t.clone(), "camp-a", 2)?;
    let _ = ledger2.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-a"))])?;
    assert_eq!(
        ledger2.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-a"),
        )])?,
        1
    );

    // Dishonest point read returns None (or wrong lower floor) while exported state holds 2.
    if let Ok(mut guard) = anchor2.lie_anchored_floor.lock() {
        *guard = Some(None);
    }
    assert_eq!(
        ledger2.effective_retired_revision_high_water_mark(&t, "camp-a"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );
    // Dishonest point read during subsequent offload also fails closed.
    ledger2.record_retired_revision_high_water_mark(t.clone(), "camp-b", 3)?;
    let _ = ledger2.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-b"))])?;
    assert_eq!(
        ledger2
            .offload_reclaimed_watermarks_to_durable_anchor(&[
                (t.clone(), String::from("camp-b"),)
            ]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );
    if let Ok(mut guard) = anchor2.lie_anchored_floor.lock() {
        *guard = None;
    }

    // 3. Forged immediate-successor history_digest (generation == prev + 1) rejected on offload.
    anchor2
        .forge_successor_history
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        ledger2
            .offload_reclaimed_watermarks_to_durable_anchor(&[
                (t.clone(), String::from("camp-b"),)
            ]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor successor history digest mismatch",
        })
    );
    anchor2
        .forge_successor_history
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // 4. Concurrent multi-step generation gap (generation == prev + 2) with honest anchor
    //    continuity and state digest is still accepted on runtime reads!
    let anchor_multi = Arc::new(CustomBehaviorAnchor::new("anchor-multi")?);
    let mut ledger_multi = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(
            Arc::clone(&anchor_multi) as Arc<dyn DurableRetiredFloorAnchor>
        )?;
    ledger_multi.record_retired_revision_high_water_mark(t.clone(), "camp-a", 2)?;
    let _ =
        ledger_multi.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-a"))])?;
    assert_eq!(
        ledger_multi.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-a"),
        )])?,
        1
    );
    // Simulate another worker sealing two consecutive generations (gen 2, gen 3) into the shared anchor.
    let _ = anchor_multi
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-peer-1"), 1)])?;
    let _ = anchor_multi
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-peer-2"), 1)])?;
    assert_eq!(
        ledger_multi.effective_retired_revision_high_water_mark(&t, "camp-a")?,
        Some(2)
    );

    // 5. Rogue non-None anchored_floor for a tenant with NO recorded checkpoint fails closed.
    let rogue_anchor = Arc::new(CustomBehaviorAnchor::new("anchor-rogue")?);
    rogue_anchor
        .force_none_checkpoint
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut guard) = rogue_anchor.lie_anchored_floor.lock() {
        *guard = Some(Some(5));
    }
    let mut rogue_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(
            Arc::clone(&rogue_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        )?;
    let c_rogue = build_active_campaign_with_params("camp-a", 1, t.clone(), digest, &["ep-1"])?;
    assert_eq!(
        test_record_delivery(
            &mut rogue_ledger,
            &c_rogue,
            "ep-1",
            "idem-rogue-1",
            1,
            EndpointExecutionState::Queued,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported floor without a tenant checkpoint",
        })
    );

    // 6. On a fresh ledger with no recorded tenant checkpoint, a structurally valid checkpoint
    //    carrying a mismatched anchor_id fails closed on runtime reads.
    let mismatch_anchor = Arc::new(CustomBehaviorAnchor::new("anchor-expected")?);
    let _ = mismatch_anchor
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-a"), 2)])?;
    mismatch_anchor
        .spoof_checkpoint_anchor_id
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut mismatch_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(
            Arc::clone(&mismatch_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        )?;
    assert_eq!(
        mismatch_ledger.effective_retired_revision_high_water_mark(&t, "camp-a"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
        })
    );
    Ok(())
}

#[test]
fn safety_stops_commit_while_surfacing_deferred_watermark_and_anchor_outcomes()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x68; 16]);
    let digest = Sha256Digest::from_bytes([0x18; 32]);
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(FaultyDurableFloorAnchor::new("anchor-stop")?);

    // 1. Reclaimed-watermark quota full: pause_in_ledger and halt_in_ledger still commit their
    //    safety stops, while surfacing WatermarkPersistenceOutcome::DeferredCapacityExhausted
    //    and incrementing deferred_watermark_observations().
    let mut ledger = EndpointExecutionLedger::new()
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    archive.insert(t.clone(), "camp-occupy", 1);
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-occupy", 1)?;
    let _ = ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-occupy"))])?;

    let mut c_pause =
        build_active_campaign_with_params("camp-pause-full", 2, t.clone(), digest, &["ep-1"])?;
    archive.insert(t.clone(), "camp-pause-full", 1);
    let _ = c_pause.pause_in_ledger(&mut ledger, 1_100, String::from(NONCE_A))?;
    assert_eq!(c_pause.state(), CampaignState::Paused);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredCapacityExhausted
    );
    assert_eq!(ledger.deferred_watermark_observations(), 1);

    let _ = c_pause.halt_in_ledger(&mut ledger, 1_200, String::from(NONCE_B))?;
    assert_eq!(c_pause.state(), CampaignState::Halted);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredCapacityExhausted
    );
    assert_eq!(ledger.deferred_watermark_observations(), 2);

    // 2. Durable anchor lookup error during watermark persistence (e.g., transient backend fault
    //    between pre-check and commit):
    //    - when local capacity has room -> PersistedLocallyAfterAnchorError (stored locally, not deferred)
    //    - when local capacity is full -> DeferredAnchorLookupFailed (deferred counter increments)
    let mut ledger_err_room = EndpointExecutionLedger::new()
        .with_reclaimed_watermark_limits(4, 4)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    archive.insert(t.clone(), "camp-anchor-room", 1);
    anchor.set_faults(AnchorFaults {
        fail_anchored_floor: true,
        ..AnchorFaults::default()
    });
    assert_eq!(
        ledger_err_room.persist_reclaimed_watermark_if_room(&t, "camp-anchor-room", Some(1)),
        WatermarkPersistenceOutcome::PersistedLocallyAfterAnchorError
    );
    assert_eq!(
        ledger_err_room.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::PersistedLocallyAfterAnchorError
    );
    assert_eq!(ledger_err_room.deferred_watermark_observations(), 0);
    assert_eq!(ledger_err_room.reclaimed_watermark_count(), 1);

    anchor.set_faults(AnchorFaults::default());
    let mut ledger_err_full = EndpointExecutionLedger::new()
        .with_reclaimed_watermark_limits(1, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    ledger_err_full.record_retired_revision_high_water_mark(t.clone(), "camp-occupy", 1)?;
    let _ = ledger_err_full
        .reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-occupy"))])?;
    archive.insert(t.clone(), "camp-anchor-full", 1);
    anchor.set_faults(AnchorFaults {
        fail_anchored_floor: true,
        ..AnchorFaults::default()
    });
    assert_eq!(
        ledger_err_full.persist_reclaimed_watermark_if_room(&t, "camp-anchor-full", Some(1)),
        WatermarkPersistenceOutcome::DeferredAnchorLookupFailed
    );
    assert_eq!(
        ledger_err_full.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredAnchorLookupFailed
    );
    assert_eq!(ledger_err_full.deferred_watermark_observations(), 1);

    // CoveredByDurableAnchor and NotApplicable outcomes are also directly surfaced.
    anchor.set_faults(AnchorFaults::default());
    let _ = anchor
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-covered"), 5)])?;
    let mut ledger_cov = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        ledger_cov.persist_reclaimed_watermark_if_room(&t, "camp-covered", None),
        WatermarkPersistenceOutcome::NotApplicable
    );
    assert_eq!(
        ledger_cov.persist_reclaimed_watermark_if_room(&t, "camp-covered", Some(3)),
        WatermarkPersistenceOutcome::CoveredByDurableAnchor
    );
    Ok(())
}

#[test]
fn restore_retired_markers_monotonic_merge_and_fresh_ledger_stale_snapshot_boundary()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x69; 16]);
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-restore-tb",
    )?);

    let mut live = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    archive.insert(t.clone(), "camp-old", 2);
    archive.insert(t.clone(), "camp-new", 4);
    live.record_retired_revision_high_water_mark(t.clone(), "camp-old", 2)?;
    let _ = live.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-old"))])?;
    assert_eq!(
        live.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-old"),
        )])?,
        1
    );

    let older_snap = live.export_retired_markers()?;

    // Advance live ledger with an additional marker and generation.
    live.record_retired_revision_high_water_mark(t.clone(), "camp-new", 4)?;
    let _ = live.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-new"))])?;
    assert_eq!(
        live.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-new"),
        )])?,
        1
    );
    live.record_retired_revision_high_water_mark(t.clone(), "camp-unarchived", 3)?;

    // 1. Merging the older snapshot into the live ledger preserves newer in-memory markers and
    //    the newer anchor checkpoint without regression.
    let _ = live.restore_retired_markers(&older_snap)?;
    assert_eq!(
        live.effective_retired_revision_high_water_mark(&t, "camp-unarchived")?,
        Some(3)
    );
    assert_eq!(
        live.durable_floor_anchor_checkpoint(&t)
            .map(|cp| cp.generation),
        Some(2)
    );

    // 2. Restoring the older snapshot onto a fresh ledger WITHOUT the anchor omits `camp-unarchived`
    //    from in-memory markers (trust boundary: caller must load latest snapshot from monotonic
    //    store) AND fails closed on effective lookups for tenant `t` because the restored
    //    checkpoint requires the durable anchor; restoring it onto a fresh ledger WITH the
    //    attached anchor advances the checkpoint to generation 2 so `camp-new` remains enforced.
    let mut fresh_detached = EndpointExecutionLedger::new();
    let _ = fresh_detached.restore_retired_markers(&older_snap)?;
    assert_eq!(
        fresh_detached.retired_revision_high_water_mark(&t, "camp-unarchived"),
        None
    );
    assert_eq!(
        fresh_detached.effective_retired_revision_high_water_mark(&t, "camp-unarchived"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor required for previously offloaded tenant continuity floors",
        })
    );
    assert_eq!(
        fresh_detached
            .durable_floor_anchor_checkpoint(&t)
            .map(|cp| cp.generation),
        Some(1)
    );

    let mut fresh_anchored = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    let _ = fresh_anchored.restore_retired_markers(&older_snap)?;
    assert_eq!(
        fresh_anchored
            .durable_floor_anchor_checkpoint(&t)
            .map(|cp| cp.generation),
        Some(2)
    );
    assert_eq!(
        fresh_anchored.effective_retired_revision_high_water_mark(&t, "camp-new")?,
        Some(4)
    );
    Ok(())
}

#[test]
fn anchor_coverage_pins_checkpoint_before_discarding_local_continuity() -> Result<(), PatchError> {
    use std::sync::Mutex;

    struct RollbackableAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        forced_checkpoint: Mutex<Option<Option<DurableFloorAnchorCheckpoint>>>,
    }

    impl RollbackableAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                forced_checkpoint: Mutex::new(None),
            })
        }
    }

    impl DurableRetiredFloorAnchor for RollbackableAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }

        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }

        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if let Ok(guard) = self.forced_checkpoint.lock()
                && let Some(ref forced) = *guard
            {
                return Ok(forced.clone());
            }
            self.inner.anchor_checkpoint(tenant_id)
        }

        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }

        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            self.inner.export_tenant_floors(tenant_id)
        }

        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }

        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }

        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }

        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }

        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }

        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t = TenantId::from_bytes([0x91; 16]);
    let t2 = TenantId::from_bytes([0x92; 16]);
    let digest = Sha256Digest::from_bytes([0x41; 32]);
    let archive1 = Arc::new(TestRetiredArchive::new());
    archive1.insert(t.clone(), "camp-unpinned", 4);
    let anchor_a = Arc::new(RollbackableAnchor::new("anchor-a")?);
    let sealed_cp = anchor_a
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-unpinned"), 4)])?;

    // Fresh ledger has NO recorded checkpoint for tenant `t`, yet attaches Archive 1 and Anchor A.
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive1) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor_a) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(ledger.durable_floor_anchor_checkpoint(&t), None);

    // Record local retired marker and reclaim under initially unrecorded anchor coverage.
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-unpinned", 4)?;
    assert_eq!(
        ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-unpinned"))])?,
        1
    );
    // The verified checkpoint MUST now be pinned before discarding the local marker.
    assert_eq!(ledger.durable_floor_anchor_checkpoint(&t), Some(&sealed_cp));
    assert_eq!(ledger.reclaimed_watermark_count(), 0);
    assert_eq!(ledger.retired_campaign_count(), 0);

    // Unchanged Archive 1 + Anchor A still reject re-admission of revision <= 4.
    let stale_rev =
        build_active_campaign_with_params("camp-unpinned", 4, t.clone(), digest, &["ep-1"])?;
    assert_eq!(
        ledger.admit_campaign(&stale_rev, 1),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-unpinned"),
            presented_revision: 4,
            retired_high_water_mark: 4,
        })
    );

    // Replacing Anchor A with a different anchor identity lacking the floor is REJECTED.
    let anchor_b = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-b",
    )?);
    assert!(matches!(
        ledger.set_durable_floor_anchor(anchor_b),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Replacing Archive 1 with an empty archive lacking the floor is REJECTED.
    let empty_archive = Arc::new(TestRetiredArchive::new());
    assert!(matches!(
        ledger.set_retired_campaign_archive(empty_archive),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Rolling back Anchor A to None (or lower generation) is REJECTED even if Archive 1 is untouched.
    if let Ok(mut guard) = anchor_a.forced_checkpoint.lock() {
        *guard = Some(None);
    }
    assert!(matches!(
        ledger.admit_campaign(&stale_rev, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    if let Ok(mut guard) = anchor_a.forced_checkpoint.lock() {
        *guard = None;
    }
    // Restoring honest Anchor A resumes normal retired-revision rejection.
    assert!(matches!(
        ledger.admit_campaign(&stale_rev, 1),
        Err(PatchError::CampaignRevisionRetired { .. })
    ));

    // When max_anchored_tenants is saturated by another tenant, observing an additional
    // anchored tenant fails closed rather than silently dropping checkpoint continuity, while an
    // unanchored tenant (no checkpoint in the anchor) still reclaims into local
    // reclaimed_watermarks without consuming an anchored-tenant slot.
    let t_unanchored = TenantId::from_bytes([0x33; 16]);
    let anchor_cap = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-cap",
    )?);
    let _ = anchor_cap.seal_reclaimed_floors(&t2, &[(String::from("camp-t2"), 2)])?;
    let _ = anchor_cap.seal_reclaimed_floors(&t, &[(String::from("camp-anchored-extra"), 4)])?;
    let archive_cap = Arc::new(TestRetiredArchive::new());
    archive_cap.insert(t2.clone(), "camp-t2", 2);
    archive_cap.insert(t.clone(), "camp-anchored-extra", 4);
    archive_cap.insert(t_unanchored.clone(), "camp-local", 6);
    let mut bounded = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(1)?
        .with_retired_campaign_archive(Arc::clone(&archive_cap) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor_cap) as Arc<dyn DurableRetiredFloorAnchor>)?;
    // Pin t2 first (fills max_anchored_tenants == 1).
    assert_eq!(
        bounded.effective_retired_revision_high_water_mark(&t2, "camp-t2")?,
        Some(2)
    );
    assert_eq!(bounded.anchored_tenant_count(), 1);
    assert_eq!(bounded.tracked_anchored_tenant_count()?, 1);
    assert_eq!(
        bounded.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::CoveredByDurableAnchor
    );
    // Reclaiming for a second anchored tenant `t` fails closed at max_anchored_tenants == 1
    // without removing `t`'s in-memory retired marker.
    bounded.record_retired_revision_high_water_mark(t.clone(), "camp-anchored-extra", 4)?;
    assert_eq!(
        bounded
            .reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-anchored-extra"))]),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    assert_eq!(
        bounded.retired_revision_high_water_mark(&t, "camp-anchored-extra"),
        Some(4)
    );
    assert_eq!(bounded.durable_floor_anchor_checkpoint(&t), None);
    assert_eq!(bounded.tracked_anchored_tenant_count()?, 1);

    // An unanchored tenant (no checkpoint in anchor_cap) still reclaims cleanly into local
    // reclaimed_watermarks without consuming an anchored-tenant slot.
    bounded.record_retired_revision_high_water_mark(t_unanchored.clone(), "camp-local", 6)?;
    assert_eq!(
        bounded.reclaim_archived_retired_markers(&[(
            t_unanchored.clone(),
            String::from("camp-local")
        )])?,
        1
    );
    assert_eq!(bounded.durable_floor_anchor_checkpoint(&t_unanchored), None);
    assert_eq!(bounded.reclaimed_watermark_count(), 1);
    assert_eq!(bounded.tenant_reclaimed_watermark_count(&t_unanchored), 1);
    assert_eq!(bounded.tracked_anchored_tenant_count()?, 1);
    Ok(())
}

#[test]
fn verified_anchor_floor_cache_avoids_repeated_full_exports_while_catching_rollback_and_dishonesty()
-> Result<(), PatchError> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        export_calls: AtomicUsize,
        lie_floor: Mutex<Option<Option<u64>>>,
        tamper_state_digest: Mutex<bool>,
        rollback_to_prev: Mutex<Option<DurableFloorAnchorCheckpoint>>,
    }

    impl CountingAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                export_calls: AtomicUsize::new(0),
                lie_floor: Mutex::new(None),
                tamper_state_digest: Mutex::new(false),
                rollback_to_prev: Mutex::new(None),
            })
        }
    }

    impl DurableRetiredFloorAnchor for CountingAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }

        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            if let Ok(guard) = self.lie_floor.lock()
                && let Some(forced) = *guard
            {
                return Ok(forced);
            }
            self.inner.anchored_floor(tenant_id, campaign_id)
        }

        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if let Ok(guard) = self.rollback_to_prev.lock()
                && let Some(ref prev) = *guard
            {
                return Ok(Some(prev.clone()));
            }
            let mut cp = self.inner.anchor_checkpoint(tenant_id)?;
            if let Some(ref mut c) = cp
                && self.tamper_state_digest.lock().is_ok_and(|g| *g)
            {
                c.floors_state_digest = Sha256Digest::from_bytes([0xBB; 32]);
            }
            Ok(cp)
        }

        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }

        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            self.export_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.export_tenant_floors(tenant_id)
        }

        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }

        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }

        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }

        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }

        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }

        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t = TenantId::from_bytes([0x93; 16]);
    let digest = Sha256Digest::from_bytes([0x43; 32]);
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t.clone(), "camp-c1", 3);
    archive.insert(t.clone(), "camp-c2", 5);
    let anchor = Arc::new(CountingAnchor::new("anchor-cache")?);

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-c1", 3)?;
    let _ = ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-c1"))])?;
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-c1"),
        )])?,
        1
    );
    let cp_gen1 =
        ledger
            .durable_floor_anchor_checkpoint(&t)
            .cloned()
            .ok_or(PatchError::InvalidField {
                field: "checkpoint",
            })?;

    // Offload already populated the verified cache; 10 repeated checks do ZERO additional exports!
    let exports_after_offload = anchor.export_calls.load(Ordering::SeqCst);
    for _ in 0..10 {
        assert_eq!(
            ledger.effective_retired_revision_high_water_mark(&t, "camp-c1")?,
            Some(3)
        );
        let stale = build_active_campaign_with_params("camp-c1", 2, t.clone(), digest, &["ep-1"])?;
        assert!(matches!(
            ledger.admit_campaign(&stale, 1),
            Err(PatchError::CampaignRevisionRetired { .. })
        ));
    }
    assert_eq!(
        anchor.export_calls.load(Ordering::SeqCst),
        exports_after_offload
    );

    // Dishonest point read at unchanged checkpoint is STILL rejected immediately!
    if let Ok(mut guard) = anchor.lie_floor.lock() {
        *guard = Some(Some(1));
    }
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-c1"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );
    if let Ok(mut guard) = anchor.lie_floor.lock() {
        *guard = None;
    }

    // Same generation with tampered floors_state_digest is STILL rejected immediately!
    if let Ok(mut guard) = anchor.tamper_state_digest.lock() {
        *guard = true;
    }
    assert!(matches!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-c1"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    if let Ok(mut guard) = anchor.tamper_state_digest.lock() {
        *guard = false;
    }

    // Honest advancement to generation 2 causes exactly 1 fresh export, then steady-state caching!
    let _ = anchor
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-c2"), 5)])?;
    let exports_before_adv = anchor.export_calls.load(Ordering::SeqCst);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-c2")?,
        Some(5)
    );
    assert_eq!(
        anchor.export_calls.load(Ordering::SeqCst),
        exports_before_adv + 1
    );
    for _ in 0..5 {
        assert_eq!(
            ledger.effective_retired_revision_high_water_mark(&t, "camp-c2")?,
            Some(5)
        );
    }
    assert_eq!(
        anchor.export_calls.load(Ordering::SeqCst),
        exports_before_adv + 1
    );

    // Rollback back to generation 1 is rejected fail-closed!
    if let Ok(mut guard) = anchor.rollback_to_prev.lock() {
        *guard = Some(cp_gen1);
    }
    assert!(matches!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-c2"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    Ok(())
}

#[test]
fn anchored_tenant_checkpoint_count_bounded_across_restore_and_offload() -> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0xA1; 16]);
    let t2 = TenantId::from_bytes([0xA2; 16]);
    let t3 = TenantId::from_bytes([0xA3; 16]);

    // Invalid max_anchored_tenants == 0 rejected.
    assert!(matches!(
        EndpointExecutionLedger::new().with_max_anchored_tenants(0),
        Err(PatchError::InvalidField {
            field: "max_anchored_tenants",
        })
    ));

    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-bound",
    )?);
    let cp1 = anchor.seal_reclaimed_floors(&t1, &[(String::from("c1"), 1)])?;
    let cp2 = anchor.seal_reclaimed_floors(&t2, &[(String::from("c2"), 2)])?;
    let cp3 = anchor.seal_reclaimed_floors(&t3, &[(String::from("c3"), 3)])?;

    // 1. Single oversized restore (3 tenants > max_anchored_tenants == 2) fails atomically.
    let mut oversized_snap = RetiredMarkersSnapshot::default();
    oversized_snap
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp1.clone());
    oversized_snap
        .durable_floor_anchor_checkpoints
        .insert(t2.clone(), cp2.clone());
    oversized_snap
        .durable_floor_anchor_checkpoints
        .insert(t3.clone(), cp3.clone());
    let mut ledger = EndpointExecutionLedger::new().with_max_anchored_tenants(2)?;
    assert_eq!(ledger.max_anchored_tenants(), 2);
    assert_eq!(
        ledger.restore_retired_markers(&oversized_snap),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(ledger.anchored_tenant_count(), 0);

    // 2. Cumulative restores up to 2 succeed (and updating an existing tenant stays at 2),
    //    then restoring a 3rd distinct tenant fails closed without mutating ledger.
    let mut snap1 = RetiredMarkersSnapshot::default();
    snap1
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp1.clone());
    let _ = ledger.restore_retired_markers(&snap1)?;
    assert_eq!(ledger.anchored_tenant_count(), 1);

    // Shrinking max_anchored_tenants below current count fails.
    let mut snap2 = RetiredMarkersSnapshot::default();
    snap2
        .durable_floor_anchor_checkpoints
        .insert(t2.clone(), cp2);
    let _ = ledger.restore_retired_markers(&snap2)?;
    assert_eq!(ledger.anchored_tenant_count(), 2);
    assert!(matches!(
        ledger.try_clone_for_test()?.with_max_anchored_tenants(1),
        Err(PatchError::InvalidField {
            field: "max_anchored_tenants",
        })
    ));
    // Re-restoring existing tenant t1 stays within limit 2.
    let _ = ledger.restore_retired_markers(&snap1)?;
    assert_eq!(ledger.anchored_tenant_count(), 2);

    // Cumulative 3rd distinct tenant fails closed.
    let mut snap3 = RetiredMarkersSnapshot::default();
    snap3
        .durable_floor_anchor_checkpoints
        .insert(t3.clone(), cp3);
    assert_eq!(
        ledger.restore_retired_markers(&snap3),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(ledger.anchored_tenant_count(), 2);

    // 3. Offloading a 3rd distinct tenant when 2 tenants are already anchored fails closed.
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t1.clone(), "c1", 1);
    archive.insert(t2.clone(), "c2", 2);
    archive.insert(t3.clone(), "c3", 3);
    let anchor_off = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-off",
    )?);
    let mut off_ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor_off) as Arc<dyn DurableRetiredFloorAnchor>)?;
    for (tid, cid, hwm) in [
        (t1.clone(), "c1", 1),
        (t2.clone(), "c2", 2),
        (t3.clone(), "c3", 3),
    ] {
        off_ledger.record_retired_revision_high_water_mark(tid.clone(), cid, hwm)?;
        let _ = off_ledger.reclaim_archived_retired_markers(&[(tid, String::from(cid))])?;
    }
    assert_eq!(
        off_ledger.offload_reclaimed_watermarks_to_durable_anchor(&[
            (t1.clone(), String::from("c1")),
            (t2.clone(), String::from("c2")),
        ])?,
        2
    );
    assert_eq!(off_ledger.anchored_tenant_count(), 2);
    assert_eq!(
        off_ledger
            .offload_reclaimed_watermarks_to_durable_anchor(&[(t3.clone(), String::from("c3"),)]),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(anchor_off.anchor_checkpoint(&t3)?, None);
    Ok(())
}

#[test]
fn verified_anchor_floor_cache_and_exact_anchored_tenant_boundaries() -> Result<(), PatchError> {
    use super::archive::VerifiedAnchorFloorCache;

    let t1 = TenantId::from_bytes([0x11; 16]);
    let t2 = TenantId::from_bytes([0x22; 16]);
    let t3 = TenantId::from_bytes([0x33; 16]);

    let anchor_a = InMemoryDurableRetiredFloorAnchor::with_anchor_id("anchor-a")?;
    let anchor_b = InMemoryDurableRetiredFloorAnchor::with_anchor_id("anchor-b")?;
    let cp_a1 = anchor_a.seal_reclaimed_floors(&t1, &[(String::from("c1"), 10)])?;
    let cp_a1_g2 = anchor_a.seal_reclaimed_floors(&t1, &[(String::from("c1"), 20)])?;
    let cp_a2 = anchor_a.seal_reclaimed_floors(&t2, &[(String::from("c2"), 30)])?;
    let cp_a3 = anchor_a.seal_reclaimed_floors(&t3, &[(String::from("c3"), 40)])?;
    let cp_b1 = anchor_b.seal_reclaimed_floors(&t1, &[(String::from("c1"), 5)])?;

    // 1. Direct VerifiedAnchorFloorCache clear(), fail-closed capacity, and anchor_id regression
    //    separation.
    let no_pinned = BTreeMap::new();
    let cache = VerifiedAnchorFloorCache::new();
    assert_eq!(
        cache.insert_verified(
            &t1,
            cp_a1_g2.clone(),
            BTreeMap::from([(String::from("c1"), 20)]),
            &no_pinned,
            0,
            16,
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 0 })
    );
    cache.insert_verified(
        &t1,
        cp_a1_g2.clone(),
        BTreeMap::from([(String::from("c1"), 20)]),
        &no_pinned,
        2,
        16,
    )?;
    assert_eq!(
        cache.lookup_verified_floor(&t1, &cp_a1_g2, "c1")?,
        Some(Some(20))
    );
    // Same anchor_id with lower generation fails closed.
    assert!(matches!(
        cache.lookup_verified_floor(&t1, &cp_a1, "c1"),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    // Different anchor_id with lower generation is a cache miss (Ok(None)), not regression.
    assert_eq!(cache.lookup_verified_floor(&t1, &cp_b1, "c1")?, None);

    // Updating existing key below cap does not evict itself.
    cache.insert_verified(
        &t1,
        cp_a1_g2.clone(),
        BTreeMap::from([(String::from("c1"), 21)]),
        &no_pinned,
        2,
        16,
    )?;
    assert_eq!(
        cache.lookup_verified_floor(&t1, &cp_a1_g2, "c1")?,
        Some(Some(21))
    );
    // Reaching cap with t2, then updating t2 in place must NOT evict t1.
    cache.insert_verified(
        &t2,
        cp_a2.clone(),
        BTreeMap::from([(String::from("c2"), 30)]),
        &no_pinned,
        2,
        16,
    )?;
    cache.insert_verified(
        &t2,
        cp_a2.clone(),
        BTreeMap::from([(String::from("c2"), 31)]),
        &no_pinned,
        2,
        16,
    )?;
    assert_eq!(
        cache.lookup_verified_floor(&t1, &cp_a1_g2, "c1")?,
        Some(Some(21))
    );
    assert_eq!(
        cache.lookup_verified_floor(&t2, &cp_a2, "c2")?,
        Some(Some(31))
    );
    // Inserting a 3rd distinct tenant at cap 2 fails closed without evicting t1 or t2.
    assert_eq!(
        cache.insert_verified(
            &t3,
            cp_a3.clone(),
            BTreeMap::from([(String::from("c3"), 40)]),
            &no_pinned,
            2,
            16,
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(
        cache.lookup_verified_floor(&t1, &cp_a1_g2, "c1")?,
        Some(Some(21))
    );
    assert_eq!(
        cache.lookup_verified_floor(&t2, &cp_a2, "c2")?,
        Some(Some(31))
    );
    assert_eq!(cache.lookup_verified_floor(&t3, &cp_a3, "c3")?, None);
    assert_eq!(cache.observed_checkpoint(&t3)?, None);
    // clear_floor_entries() removes cached floor maps while preserving observed checkpoints;
    // clear_all() removes both.
    cache.clear_floor_entries()?;
    assert_eq!(cache.lookup_verified_floor(&t1, &cp_a1_g2, "c1")?, None);
    assert_eq!(cache.lookup_verified_floor(&t2, &cp_a2, "c2")?, None);
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a1_g2.clone()));
    assert_eq!(cache.observed_checkpoint(&t2)?, Some(cp_a2.clone()));
    cache.clear_all()?;
    assert_eq!(cache.observed_checkpoint(&t1)?, None);
    assert_eq!(cache.observed_checkpoint(&t2)?, None);

    // 2. Exact boundary on restore_retired_markers (snapshot.len() == max_anchored_tenants)
    //    and with_max_anchored_tenants (exact current anchored count succeeds).
    let mut exact_snap = RetiredMarkersSnapshot::default();
    exact_snap
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp_a1_g2.clone());
    exact_snap
        .durable_floor_anchor_checkpoints
        .insert(t2.clone(), cp_a2.clone());
    let mut exact_ledger = EndpointExecutionLedger::new().with_max_anchored_tenants(2)?;
    let _ = exact_ledger.restore_retired_markers(&exact_snap)?;
    assert_eq!(exact_ledger.anchored_tenant_count(), 2);
    let exact_ledger = exact_ledger.with_max_anchored_tenants(2)?;
    assert_eq!(exact_ledger.max_anchored_tenants(), 2);

    // 3. Single-batch reclaim covering TWO retired campaigns for the SAME unpinned tenant
    //    under max_anchored_tenants == 1 must pin the tenant once and cover both via anchor.
    let anchor_same = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-same-tenant",
    )?);
    let _ = anchor_same
        .seal_reclaimed_floors(&t1, &[(String::from("c1"), 5), (String::from("c2"), 7)])?;
    let archive_same = Arc::new(TestRetiredArchive::new());
    archive_same.insert(t1.clone(), "c1", 5);
    archive_same.insert(t1.clone(), "c2", 7);
    let mut same_ledger =
        EndpointExecutionLedger::new()
            .with_max_anchored_tenants(1)?
            .with_reclaimed_watermark_limits(1, 1)?
            .with_retired_campaign_archive(
                Arc::clone(&archive_same) as Arc<dyn RetiredCampaignArchive>
            )?
            .with_durable_floor_anchor(
                Arc::clone(&anchor_same) as Arc<dyn DurableRetiredFloorAnchor>
            )?;
    same_ledger.record_retired_revision_high_water_mark(t1.clone(), "c1", 5)?;
    same_ledger.record_retired_revision_high_water_mark(t1.clone(), "c2", 7)?;
    assert_eq!(
        same_ledger.reclaim_archived_retired_markers(&[
            (t1.clone(), String::from("c1")),
            (t1.clone(), String::from("c2")),
        ])?,
        2
    );
    assert_eq!(same_ledger.anchored_tenant_count(), 1);
    assert_eq!(same_ledger.reclaimed_watermark_count(), 0);

    // 4. Preflight capacity at exact max_anchored_tenants boundary (1/1 pinned by t1):
    //    (a) anchored tenant t2 fails closed with ExecutionLedgerCapacityExceeded rather than
    //        silently exceeding the unified anchored-tenant cap;
    //    (b) unanchored tenant t3 with a full reclaimed watermark slot hits its per-tenant quota.
    let anchor_preflight = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-preflight",
    )?);
    let cp_pf_t1 = anchor_preflight.seal_reclaimed_floors(&t1, &[(String::from("c1"), 2)])?;
    let _ = anchor_preflight.seal_reclaimed_floors(&t2, &[(String::from("c-target"), 5)])?;
    let archive_pf = Arc::new(TestRetiredArchive::new());
    archive_pf.insert(t2.clone(), "c-target", 5);
    archive_pf.insert(t3.clone(), "c-other", 1);
    archive_pf.insert(t3.clone(), "c-local-target", 5);

    let mut pf_snap = RetiredMarkersSnapshot::default();
    pf_snap
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), cp_pf_t1);
    let mut pf_ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(1)?
        .with_reclaimed_watermark_limits(2, 1)?
        .with_retired_campaign_archive(Arc::clone(&archive_pf) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(
            Arc::clone(&anchor_preflight) as Arc<dyn DurableRetiredFloorAnchor>
        )?;
    let _ = pf_ledger.restore_retired_markers(&pf_snap)?;
    // Fill unanchored t3's sole reclaimed watermark slot with c-other (not in anchor).
    pf_ledger.record_retired_revision_high_water_mark(t3.clone(), "c-other", 1)?;
    let _ = pf_ledger.reclaim_archived_retired_markers(&[(t3.clone(), String::from("c-other"))])?;
    assert_eq!(pf_ledger.anchored_tenant_count(), 1);
    assert_eq!(pf_ledger.tracked_anchored_tenant_count()?, 1);
    assert_eq!(pf_ledger.reclaimed_watermark_count(), 1);

    let mut t2_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("c-target"),
        revision: 6,
        tenant_id: t2.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery_for_tenant_and_digest(t2, None, default_content_digest())?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    t2_camp.activate()?;
    assert_eq!(
        pf_ledger.admit_campaign(&t2_camp, 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );

    let mut t3_camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("c-local-target"),
        revision: 6,
        tenant_id: t3.clone(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery_for_tenant_and_digest(t3, None, default_content_digest())?,
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("w1"),
                default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
            },
            wave_cohorts: vec![cohort_with_digest(&["ep-1"])?],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    t3_camp.activate()?;
    assert_eq!(
        pf_ledger.admit_campaign(&t3_camp, 1),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 1,
        })
    );
    Ok(())
}

#[test]
fn safety_stop_and_terminal_delivery_survive_anchor_and_archive_faults_while_forward_paths_fail_closed()
-> Result<(), PatchError> {
    let t1 = tenant();
    let anchor = Arc::new(FaultyDurableFloorAnchor::new("anchor-safety-resilience")?);
    let _ = anchor.inner.seal_reclaimed_floors(
        &t1,
        &[
            (String::from("camp-pause"), 1),
            (String::from("camp-halt"), 1),
            (String::from("camp-gate"), 1),
            (String::from("camp-term"), 1),
        ],
    )?;
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t1.clone(), "camp-pause", 1);
    archive.insert(t1.clone(), "camp-halt", 1);
    archive.insert(t1.clone(), "camp-gate", 1);
    archive.insert(t1.clone(), "camp-term", 1);

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    let mut camp_pause = build_active_campaign_with_params(
        "camp-pause",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let mut camp_halt = build_active_campaign_with_params(
        "camp-halt",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    let mut camp_gate = build_active_campaign_with_params(
        "camp-gate",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1", "ep-2"],
    )?;
    let camp_term = build_active_campaign_with_params(
        "camp-term",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;

    ledger.admit_campaign(&camp_pause, 1)?;
    ledger.admit_campaign(&camp_halt, 1)?;
    ledger.admit_campaign(&camp_gate, 1)?;
    ledger.admit_campaign(&camp_term, 1)?;
    let _ = test_record_delivery(
        &mut ledger,
        &camp_term,
        "ep-1",
        "idem-term-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    let _ = test_record_delivery(
        &mut ledger,
        &camp_term,
        "ep-1",
        "idem-term-1",
        1,
        EndpointExecutionState::Dispatched,
    )?;

    // 1. Anchor lookup outage: pause succeeds and persists observed archive HWM locally as fallback,
    //    while forward admission and non-terminal delivery still fail closed.
    anchor.set_faults(AnchorFaults {
        fail_checkpoint: true,
        ..AnchorFaults::default()
    });
    assert!(matches!(
        ledger.admit_campaign(&camp_pause, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert!(matches!(
        test_record_delivery(
            &mut ledger,
            &camp_term,
            "ep-1",
            "idem-term-1",
            1,
            EndpointExecutionState::Applying,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    let pause_epoch = camp_pause.pause_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;
    assert_eq!(pause_epoch, 2);
    assert_eq!(camp_pause.state(), CampaignState::Paused);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::PersistedLocallyAfterAnchorError
    );
    assert_eq!(ledger.deferred_watermark_observations(), 0);

    // 2. Archive lookup outage: halt succeeds, increments deferred counter, and surfaces outcome.
    anchor.set_faults(AnchorFaults::default());
    archive.set_fail(true);
    let halt_epoch = camp_halt.halt_in_ledger(&mut ledger, 2_100, String::from(NONCE_B))?;
    assert_eq!(halt_epoch, 2);
    assert_eq!(camp_halt.state(), CampaignState::Halted);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredArchiveLookupFailed
    );
    assert_eq!(ledger.deferred_watermark_observations(), 1);

    // 3. Archive regression (deleted entry below local/anchored floor):
    //    - terminal delivery commits and records DeferredArchiveRegressionObserved
    //    - gate halt commits despite archive regression
    //    - gate promote/soak fails closed on the same archive regression
    archive.set_fail(false);
    // Advance camp_term to Applying while backends are healthy, then inject archive regression.
    let _ = test_record_delivery(
        &mut ledger,
        &camp_term,
        "ep-1",
        "idem-term-1",
        1,
        EndpointExecutionState::Applying,
    )?;
    archive.remove(&t1, "camp-term");
    archive.remove(&t1, "camp-gate");

    let term_outcome = test_record_delivery(
        &mut ledger,
        &camp_term,
        "ep-1",
        "idem-term-1",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    assert_eq!(term_outcome, DeliveryOutcome::Transitioned);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredArchiveRegressionObserved
    );
    assert_eq!(ledger.deferred_watermark_observations(), 2);

    // Non-halting gate evaluation (healthy signals) must fail closed on archive regression.
    let empty_unstarted = BTreeMap::new();
    let promote_err = camp_gate.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        2_200,
        &[HealthSignalObservation {
            signal_id: "agent-health",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 2_200,
        }],
        &empty_unstarted,
        NONCE_C,
    );
    assert!(matches!(
        promote_err,
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Halting gate evaluation (critical health signal breach) must still succeed despite regression.
    let halt_eval = camp_gate.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        2_300,
        &[HealthSignalObservation {
            signal_id: "agent-health",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: 2_300,
        }],
        &empty_unstarted,
        NONCE_D,
    )?;
    assert!(matches!(halt_eval.decision, GateDecision::Halted { .. }));
    assert_eq!(camp_gate.state(), CampaignState::Halted);
    assert_eq!(
        ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredArchiveRegressionObserved
    );
    assert_eq!(ledger.deferred_watermark_observations(), 3);

    // 4. When local reclaimed capacity is full and the anchor is unreachable, pause still succeeds
    //    and reports DeferredAnchorLookupFailed while incrementing deferred_watermark_observations.
    let full_anchor = Arc::new(FaultyDurableFloorAnchor::new("anchor-cap-full")?);
    let _ = full_anchor
        .inner
        .seal_reclaimed_floors(&t1, &[(String::from("camp-cap-target"), 1)])?;
    let full_archive = Arc::new(TestRetiredArchive::new());
    full_archive.insert(t1.clone(), "camp-cap-target", 1);

    let mut full_ledger =
        EndpointExecutionLedger::new()
            .with_reclaimed_watermark_limits(1, 1)?
            .with_retired_campaign_archive(
                Arc::clone(&full_archive) as Arc<dyn RetiredCampaignArchive>
            )?
            .with_durable_floor_anchor(
                Arc::clone(&full_anchor) as Arc<dyn DurableRetiredFloorAnchor>
            )?;
    // Occupy the single local reclaimed watermark slot with an unrelated key not in the anchor.
    full_ledger.record_retired_revision_high_water_mark(t1.clone(), "camp-cap-fill", 1)?;
    full_archive.insert(t1.clone(), "camp-cap-fill", 1);
    let _ = full_ledger
        .reclaim_archived_retired_markers(&[(t1.clone(), String::from("camp-cap-fill"))])?;

    let mut camp_cap = build_active_campaign_with_params(
        "camp-cap-target",
        2,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    full_ledger.admit_campaign(&camp_cap, 1)?;
    full_anchor.set_faults(AnchorFaults {
        fail_checkpoint: true,
        ..AnchorFaults::default()
    });
    let _ = camp_cap.pause_in_ledger(&mut full_ledger, 2_400, String::from(NONCE_E))?;
    assert_eq!(camp_cap.state(), CampaignState::Paused);
    assert_eq!(
        full_ledger.last_watermark_persistence_outcome(),
        WatermarkPersistenceOutcome::DeferredAnchorLookupFailed
    );
    assert_eq!(full_ledger.deferred_watermark_observations(), 1);

    // 5. A campaign revision genuinely retired in local state still fails closed even on pause/halt.
    let mut retired_camp = build_active_campaign_with_params(
        "camp-truly-retired",
        1,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    ledger.record_retired_revision_high_water_mark(t1, "camp-truly-retired", 2)?;
    assert_eq!(
        retired_camp.pause_in_ledger(&mut ledger, 2_500, String::from(NONCE_A)),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-truly-retired"),
            presented_revision: 1,
            retired_high_water_mark: 2,
        })
    );
    Ok(())
}

#[test]
fn observed_anchor_checkpoints_survive_clone_and_floor_cache_eviction_on_read_only_paths()
-> Result<(), PatchError> {
    struct LocalRollbackAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        forced_checkpoint: std::sync::Mutex<Option<Option<DurableFloorAnchorCheckpoint>>>,
    }

    impl LocalRollbackAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                forced_checkpoint: std::sync::Mutex::new(None),
            })
        }
    }

    impl DurableRetiredFloorAnchor for LocalRollbackAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }

        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }

        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if let Ok(guard) = self.forced_checkpoint.lock()
                && let Some(ref forced) = *guard
            {
                return Ok(forced.clone());
            }
            self.inner.anchor_checkpoint(tenant_id)
        }

        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }

        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            self.inner.export_tenant_floors(tenant_id)
        }

        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }

        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }

        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }

        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }

        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }

        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x44; 16]);
    let anchor = Arc::new(LocalRollbackAnchor::new("anchor-observed-cp")?);
    let cp_gen1 = anchor
        .inner
        .seal_reclaimed_floors(&t1, &[(String::from("camp-a"), 3)])?;
    let _cp_gen2 = anchor.inner.seal_reclaimed_floors(
        &t1,
        &[(String::from("camp-a"), 3), (String::from("camp-b"), 5)],
    )?;
    let _ = anchor
        .inner
        .seal_reclaimed_floors(&t2, &[(String::from("camp-t2"), 2)])?;

    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t1.clone(), "camp-a", 3);
    archive.insert(t1.clone(), "camp-b", 5);
    archive.insert(t2.clone(), "camp-t2", 2);

    // Build ledger with NO pre-pinned checkpoints for t1 or t2, max_anchored_tenants = 2.
    let ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    let camp_t1 = build_active_campaign_with_params(
        "camp-a",
        4,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;

    // Read-only check observes generation 2 checkpoint for unpinned tenant t1.
    let _ = ledger.check_not_retired(&camp_t1)?;
    assert_eq!(ledger.anchored_tenant_count(), 0);

    // Clone the ledger before rolling back the anchor to generation 1.
    let cloned_ledger = ledger.try_clone_for_test()?;

    // Observe tenant t2 as well so max_anchored_tenants == 2 slots are filled.
    let camp_t2 =
        build_active_campaign_with_params("camp-t2", 3, t2, default_content_digest(), &["ep-1"])?;
    let _ = ledger.check_not_retired(&camp_t2)?;

    if let Ok(mut guard) = anchor.forced_checkpoint.lock() {
        *guard = Some(Some(cp_gen1.clone()));
    }

    // Both original and cloned ledgers must detect the generation rollback on read-only path.
    assert!(matches!(
        ledger.check_not_retired(&camp_t1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert!(matches!(
        cloned_ledger.check_not_retired(&camp_t1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // A 3rd anchored tenant beyond max_anchored_tenants == 2 must fail closed rather than
    // silently dropping its observed checkpoint or evicting t1/t2 continuity.
    if let Ok(mut guard) = anchor.forced_checkpoint.lock() {
        *guard = None;
    }
    let t3 = TenantId::from_bytes([0x66; 16]);
    let _ = anchor
        .inner
        .seal_reclaimed_floors(&t3, &[(String::from("camp-t3"), 1)])?;
    archive.insert(t3.clone(), "camp-t3", 1);
    let camp_t3 =
        build_active_campaign_with_params("camp-t3", 2, t3, default_content_digest(), &["ep-1"])?;
    assert_eq!(
        ledger.check_not_retired(&camp_t3),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(ledger.tracked_anchored_tenant_count()?, 2);

    for i in 0..80u32 {
        let cname = format!("camp-cycle-{i}");
        archive.insert(t1.clone(), &cname, 1);
        let c = build_active_campaign_with_params(
            &cname,
            2,
            t1.clone(),
            default_content_digest(),
            &["ep-1"],
        )?;
        let _ = ledger.check_not_retired(&c)?;
    }
    if let Ok(mut guard) = anchor.forced_checkpoint.lock() {
        *guard = Some(Some(cp_gen1.clone()));
    }
    assert!(matches!(
        ledger.check_not_retired(&camp_t1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Setting max_anchored_tenants below observed count must fail closed.
    let ledger_for_shrink = ledger.try_clone_for_test()?;
    assert!(matches!(
        ledger_for_shrink.with_max_anchored_tenants(1),
        Err(PatchError::InvalidField {
            field: "max_anchored_tenants",
        })
    ));

    // Exported snapshot includes observed checkpoints so restoring against a rolled-back anchor
    // fails closed immediately, and restoring against an honest anchor then rolling back catches
    // the regression on read-only checks.
    let exported = ledger.export_retired_markers()?;
    assert!(exported.durable_floor_anchor_checkpoints.contains_key(&t1));
    let mut rollback_restore_ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert!(matches!(
        rollback_restore_ledger.restore_retired_markers(&exported),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    if let Ok(mut guard) = anchor.forced_checkpoint.lock() {
        *guard = None;
    }
    let mut restored_ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    let _ = restored_ledger.restore_retired_markers(&exported)?;
    if let Ok(mut guard) = anchor.forced_checkpoint.lock() {
        *guard = Some(Some(cp_gen1));
    }
    assert!(matches!(
        restored_ledger.check_not_retired(&camp_t1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    Ok(())
}

#[test]
fn compliance_evidence_projection_succeeds_from_compacted_terminal_tombstones()
-> Result<(), PatchError> {
    let t1 = tenant();
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let signer = principal("svc:compliance-tombstone")?;
    let keys = signer_keys("compliance-tombstone", 0x92);
    let auth = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &keys,
    }];
    let policy_digest = Sha256Digest::from_bytes([0xcd; 32]);

    let mut ledger = EndpointExecutionLedger::new();
    let camp = build_active_campaign_with_params(
        "camp-ev-tombstone",
        1,
        t1.clone(),
        default_content_digest(),
        &["ep-1", "ep-2"],
    )?;

    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-tomb-1", 1, state)?;
    }

    let lookup = LedgerExecutionLookup {
        tenant_id: &t1,
        campaign_id: "camp-ev-tombstone",
        campaign_revision: 1,
        content_digest: default_content_digest(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-tomb-1",
    };
    let meta = ComplianceEvidenceMetadata {
        record_id: "ev-tomb-001",
        signer_id: &signer,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-16T11:00:00Z",
        framework: "CIS",
        framework_version: "8.1",
        control_id: "CIS-7.3",
    };
    let record_before = ledger
        .get(
            &t1,
            "camp-ev-tombstone",
            1,
            default_content_digest(),
            "ep-1",
            "idem-tomb-1",
        )
        .ok_or(PatchError::InvalidCampaignState {
            reason: "expected live execution record before compaction",
        })?
        .clone();
    let payload = build_patch_compliance_evidence_signing_payload(
        &record_before,
        crypto.expected_suite,
        &meta,
    )?;
    let env = sign_envelope(SignatureDomain::Evidence, payload, &keys)?;

    let emitted_before =
        emit_patch_compliance_evidence_from_ledger(&ledger, &lookup, &meta, &env, &auth, &crypto)?;

    // Compact terminal records for the tenant into tombstones.
    let compacted = ledger.compact_terminal_records_for_tenant(&t1);
    assert_eq!(compacted, 1);
    assert!(
        ledger
            .get(
                &t1,
                "camp-ev-tombstone",
                1,
                default_content_digest(),
                "ep-1",
                "idem-tomb-1",
            )
            .is_none()
    );

    // Compliance evidence projection must still succeed identically from the compacted tombstone.
    let emitted_after =
        emit_patch_compliance_evidence_from_ledger(&ledger, &lookup, &meta, &env, &auth, &crypto)?;
    assert_eq!(emitted_after, emitted_before);

    // An endpoint with no record and no tombstone still fails closed.
    let missing_lookup = LedgerExecutionLookup {
        endpoint_id: "ep-2",
        idempotency_key: "idem-tomb-2",
        ..lookup
    };
    assert_eq!(
        emit_patch_compliance_evidence_from_ledger(
            &ledger,
            &missing_lookup,
            &meta,
            &env,
            &auth,
            &crypto,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "execution record not found in ledger",
        })
    );
    Ok(())
}

#[test]
fn anchor_checkpoint_merge_cache_export_migration_and_safety_stop_boundaries()
-> Result<(), PatchError> {
    use super::archive::{
        SafetyStopRetirementCheck, VerifiedAnchorFloorCache, merge_expected_anchor_checkpoint,
    };

    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x51; 16]);
    let t3 = TenantId::from_bytes([0x52; 16]);

    let mk_cp = |anchor_id: &str, generation: u64, h: u8, s: u8| DurableFloorAnchorCheckpoint {
        anchor_id: String::from(anchor_id),
        generation,
        history_digest: Sha256Digest::from_bytes([h; 32]),
        floors_state_digest: Sha256Digest::from_bytes([s; 32]),
    };

    // 1. merge_expected_anchor_checkpoint rejects equal-generation divergent checkpoints.
    let cp_a2 = mk_cp("anchor-a", 2, 0x11, 0x22);
    let cp_a2_diverged = mk_cp("anchor-a", 2, 0x11, 0x33);
    assert!(matches!(
        merge_expected_anchor_checkpoint(Some(&cp_a2), Some(&cp_a2_diverged)),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert_eq!(
        merge_expected_anchor_checkpoint(Some(&cp_a2), Some(&cp_a2))?,
        Some(cp_a2.clone())
    );

    // 2. VerifiedAnchorFloorCache::observe_verified_checkpoint enforces anchor identity,
    //    monotonic generation, fail-closed errors, and unified pinned + observed capacity.
    let no_pinned = BTreeMap::new();
    let cache = VerifiedAnchorFloorCache::new();
    cache.observe_verified_checkpoint(&t1, cp_a2.clone(), &no_pinned, 1)?;
    assert_eq!(cache.observed_len()?, 1);
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a2.clone()));

    // At capacity (len == max_entries == 1), a distinct tenant fails closed.
    assert_eq!(
        cache.observe_verified_checkpoint(&t2, mk_cp("anchor-a", 1, 0x21, 0x22), &no_pinned, 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    assert_eq!(cache.observed_len()?, 1);
    assert_eq!(cache.observed_checkpoint(&t2)?, None);

    // Unified pinned + observed capacity: even with an empty observed map, a pinned tenant t1
    // occupies the sole slot under max_entries == 1, so observing t2 fails closed.
    let pinned_t1 = BTreeMap::from([(t1.clone(), cp_a2.clone())]);
    let empty_cache = VerifiedAnchorFloorCache::new();
    assert_eq!(
        empty_cache.observe_verified_checkpoint(
            &t2,
            mk_cp("anchor-a", 1, 0x21, 0x22),
            &pinned_t1,
            1
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    // Observing the already-pinned tenant t1 at higher generation succeeds within the same slot.
    let cp_a3 = mk_cp("anchor-a", 3, 0x51, 0x52);
    empty_cache.observe_verified_checkpoint(&t1, cp_a3.clone(), &pinned_t1, 1)?;
    assert_eq!(empty_cache.tracked_tenant_count(&pinned_t1)?, 1);

    // Different anchor_id with higher generation fails closed without overwriting.
    assert!(matches!(
        cache.observe_verified_checkpoint(&t1, mk_cp("anchor-b", 5, 0x41, 0x42), &no_pinned, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a2.clone()));

    // Same anchor_id with lower generation fails closed without regressing.
    assert!(matches!(
        cache.observe_verified_checkpoint(&t1, mk_cp("anchor-a", 1, 0x01, 0x02), &no_pinned, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a2.clone()));

    // Same anchor_id and equal generation with different digest fails closed without overwriting.
    assert!(matches!(
        cache.observe_verified_checkpoint(&t1, cp_a2_diverged, &no_pinned, 1),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a2.clone()));

    // Identical checkpoint is an idempotent Ok(()), and strictly higher generation updates it.
    cache.observe_verified_checkpoint(&t1, cp_a2, &no_pinned, 1)?;
    cache.observe_verified_checkpoint(&t1, cp_a3.clone(), &no_pinned, 1)?;
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_a3));

    // 3. check_not_retired_for_safety_stop returns Verified when archived == required_floor
    //    and campaign revision is strictly above the floor, and ArchiveRegressionObserved when
    //    archived < required_floor.
    let archive_ss = Arc::new(TestRetiredArchive::new());
    archive_ss.insert(t1.clone(), "camp-ss-floor", 2);
    let mut ledger_ss = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive_ss) as Arc<dyn RetiredCampaignArchive>)?;
    let _ = ledger_ss.restore_retired_markers(&RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: vec![RetiredCampaignMarker {
            tenant_id: t1.clone(),
            campaign_id: String::from("camp-ss-floor"),
            retired_high_water_mark: 2,
        }],
        durable_floor_anchor_checkpoints: BTreeMap::new(),
    })?;
    let camp_ss = build_active_campaign_with_params(
        "camp-ss-floor",
        3,
        t1.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    assert!(matches!(
        ledger_ss.check_not_retired_for_safety_stop(&camp_ss)?,
        SafetyStopRetirementCheck::Verified {
            observed_hwm: Some(2),
        }
    ));
    archive_ss.insert(t1.clone(), "camp-ss-floor", 1);
    assert!(matches!(
        ledger_ss.check_not_retired_for_safety_stop(&camp_ss)?,
        SafetyStopRetirementCheck::ArchiveRegressionObserved
    ));

    // 4. export_retired_markers merges monotonic observed checkpoints with pinned checkpoints
    //    while unified capacity prevents a 3rd tenant from ever entering observed_checkpoints.
    let mut ledger_exp = EndpointExecutionLedger::new().with_max_anchored_tenants(2)?;
    let _ = ledger_exp.restore_retired_markers(&RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: Vec::new(),
        durable_floor_anchor_checkpoints: BTreeMap::from([
            (t1.clone(), mk_cp("anchor-a", 2, 0x11, 0x22)),
            (t2.clone(), mk_cp("anchor-a", 4, 0x31, 0x32)),
        ]),
    })?;
    assert_eq!(ledger_exp.tracked_anchored_tenant_count()?, 2);
    // Attempting to observe a 3rd tenant while pinned holds 2/2 fails closed.
    assert_eq!(
        ledger_exp
            .verified_anchor_floor_cache
            .observe_verified_checkpoint(
                &t3,
                mk_cp("anchor-a", 1, 0x71, 0x72),
                &ledger_exp.durable_floor_anchor_checkpoints,
                2,
            ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );
    // Advance t1 observed checkpoint to gen 3 (same anchor): export includes gen 3 for t1 and
    // preserves gen 4 for t2 without truncation.
    let cp_t1_gen3 = mk_cp("anchor-a", 3, 0x61, 0x62);
    ledger_exp
        .verified_anchor_floor_cache
        .observe_verified_checkpoint(
            &t1,
            cp_t1_gen3.clone(),
            &ledger_exp.durable_floor_anchor_checkpoints,
            2,
        )?;
    let exp2 = ledger_exp.export_retired_markers()?;
    assert_eq!(exp2.durable_floor_anchor_checkpoints.len(), 2);
    assert_eq!(
        exp2.durable_floor_anchor_checkpoints.get(&t1),
        Some(&cp_t1_gen3)
    );
    assert_eq!(
        exp2.durable_floor_anchor_checkpoints.get(&t2),
        Some(&mk_cp("anchor-a", 4, 0x31, 0x32))
    );
    assert!(!exp2.durable_floor_anchor_checkpoints.contains_key(&t3));

    // Export must never overwrite a pinned checkpoint with a different anchor (even at a higher
    // generation) or with an equal-generation observed checkpoint on the same anchor.
    let mut ledger_guard = EndpointExecutionLedger::new().with_max_anchored_tenants(4)?;
    let pinned_t1 = mk_cp("anchor-a", 4, 0x11, 0x22);
    let pinned_t2 = mk_cp("anchor-a", 4, 0x51, 0x52);
    let pinned_t3 = mk_cp("anchor-a", 5, 0x61, 0x62);
    let empty_pinned = BTreeMap::new();
    ledger_guard
        .verified_anchor_floor_cache
        .observe_verified_checkpoint(&t1, mk_cp("anchor-b", 9, 0x33, 0x44), &empty_pinned, 4)?;
    ledger_guard
        .verified_anchor_floor_cache
        .observe_verified_checkpoint(&t2, mk_cp("anchor-a", 4, 0x91, 0x92), &empty_pinned, 4)?;
    ledger_guard
        .verified_anchor_floor_cache
        .observe_verified_checkpoint(&t3, mk_cp("anchor-a", 3, 0xA1, 0xA2), &empty_pinned, 4)?;
    ledger_guard
        .durable_floor_anchor_checkpoints
        .insert(t1.clone(), pinned_t1.clone());
    ledger_guard
        .durable_floor_anchor_checkpoints
        .insert(t2.clone(), pinned_t2.clone());
    ledger_guard
        .durable_floor_anchor_checkpoints
        .insert(t3.clone(), pinned_t3.clone());
    let exp_guard = ledger_guard.export_retired_markers()?;
    assert_eq!(
        exp_guard.durable_floor_anchor_checkpoints.get(&t1),
        Some(&pinned_t1)
    );
    assert_eq!(
        exp_guard.durable_floor_anchor_checkpoints.get(&t2),
        Some(&pinned_t2)
    );
    assert_eq!(
        exp_guard.durable_floor_anchor_checkpoints.get(&t3),
        Some(&pinned_t3)
    );

    // 5. migrate_durable_floor_anchor preserves unified capacity and atomically migrates and pins
    //    every tracked tenant (pinned + observed) within max_anchored_tenants.
    let src_anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mig-src",
    )?);
    let src_cp_t1 = src_anchor.seal_reclaimed_floors(&t1, &[(String::from("camp-m1"), 2)])?;
    let _src_cp_t2 = src_anchor.seal_reclaimed_floors(&t2, &[(String::from("camp-m2"), 4)])?;
    let archive_mig = Arc::new(TestRetiredArchive::new());
    archive_mig.insert(t1.clone(), "camp-m1", 2);
    archive_mig.insert(t2.clone(), "camp-m2", 4);

    // Case 5a: max_anchored_tenants = 1; t1 is pinned (at capacity). Observing anchored tenant t2
    // fails closed with ExecutionLedgerCapacityExceeded; migrating migrates t1 cleanly.
    let dst_anchor_a = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mig-dst-a",
    )?);
    let mut ledger_mig_a = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(1)?
        .with_retired_campaign_archive(Arc::clone(&archive_mig) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&src_anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    let _ = ledger_mig_a.restore_retired_markers(&RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: Vec::new(),
        durable_floor_anchor_checkpoints: BTreeMap::from([(t1.clone(), src_cp_t1.clone())]),
    })?;
    let camp_m2 = build_active_campaign_with_params(
        "camp-m2",
        5,
        t2.clone(),
        default_content_digest(),
        &["ep-1"],
    )?;
    ledger_mig_a.verified_anchor_floor_cache.clear_all()?;
    assert_eq!(
        ledger_mig_a.check_not_retired(&camp_m2),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    ledger_mig_a.migrate_durable_floor_anchor(
        Arc::clone(&dst_anchor_a) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(ledger_mig_a.anchored_tenant_count(), 1);
    assert_eq!(ledger_mig_a.tracked_anchored_tenant_count()?, 1);
    assert_eq!(
        ledger_mig_a
            .durable_floor_anchor_checkpoint(&t1)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-mig-dst-a")
    );
    assert!(ledger_mig_a.durable_floor_anchor_checkpoint(&t2).is_none());

    // Case 5b: max_anchored_tenants = 2; t1 is pinned and t2 is read-observed -> unified tracked
    // count is 2 (shrinking to 1 fails closed), and migration atomically migrates and pins BOTH.
    let src_anchor_b = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mig-src-b",
    )?);
    let src_cp_b_t1 = src_anchor_b.seal_reclaimed_floors(&t1, &[(String::from("camp-m1"), 2)])?;
    let _src_cp_b_t2 = src_anchor_b.seal_reclaimed_floors(&t2, &[(String::from("camp-m2"), 4)])?;
    let dst_anchor_b = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mig-dst-b",
    )?);
    let mut ledger_mig_b = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(2)?
        .with_retired_campaign_archive(Arc::clone(&archive_mig) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(
            Arc::clone(&src_anchor_b) as Arc<dyn DurableRetiredFloorAnchor>
        )?;
    let _ = ledger_mig_b.restore_retired_markers(&RetiredMarkersSnapshot {
        retired_markers: Vec::new(),
        reclaimed_watermarks: Vec::new(),
        durable_floor_anchor_checkpoints: BTreeMap::from([(t1.clone(), src_cp_b_t1)]),
    })?;
    let _ = ledger_mig_b.check_not_retired(&camp_m2)?;
    assert_eq!(ledger_mig_b.anchored_tenant_count(), 1);
    assert_eq!(ledger_mig_b.tracked_anchored_tenant_count()?, 2);
    assert!(matches!(
        ledger_mig_b
            .try_clone_for_test()?
            .with_max_anchored_tenants(1),
        Err(PatchError::InvalidField {
            field: "max_anchored_tenants",
        })
    ));
    ledger_mig_b.migrate_durable_floor_anchor(
        Arc::clone(&dst_anchor_b) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(ledger_mig_b.anchored_tenant_count(), 2);
    assert_eq!(ledger_mig_b.tracked_anchored_tenant_count()?, 2);
    assert_eq!(
        ledger_mig_b
            .durable_floor_anchor_checkpoint(&t1)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-mig-dst-b")
    );
    assert_eq!(
        ledger_mig_b
            .durable_floor_anchor_checkpoint(&t2)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-mig-dst-b")
    );
    Ok(())
}

#[test]
fn verified_anchor_floor_cache_batch_and_replace_enforce_capacity_and_monotonicity()
-> Result<(), PatchError> {
    let cache = super::archive::VerifiedAnchorFloorCache::new();
    let t1 = TenantId::parse("00000000-0000-4000-8000-000000000001")
        .map_err(|_| PatchError::InvalidField { field: "tenant_id" })?;
    let t2 = TenantId::parse("00000000-0000-4000-8000-000000000002")
        .map_err(|_| PatchError::InvalidField { field: "tenant_id" })?;
    let cp_t1_g1 = DurableFloorAnchorCheckpoint {
        anchor_id: String::from("anchor-cache"),
        generation: 1,
        floors_state_digest: Sha256Digest::from_bytes([0x11; 32]),
        history_digest: Sha256Digest::from_bytes([0x21; 32]),
    };
    let cp_t1_g2 = DurableFloorAnchorCheckpoint {
        anchor_id: String::from("anchor-cache"),
        generation: 2,
        floors_state_digest: Sha256Digest::from_bytes([0x12; 32]),
        history_digest: Sha256Digest::from_bytes([0x22; 32]),
    };
    let cp_t2_g1 = DurableFloorAnchorCheckpoint {
        anchor_id: String::from("anchor-cache"),
        generation: 1,
        floors_state_digest: Sha256Digest::from_bytes([0x31; 32]),
        history_digest: Sha256Digest::from_bytes([0x41; 32]),
    };

    let empty = BTreeMap::new();
    cache.observe_verified_checkpoint_batch(&empty, &empty, 0)?;
    assert_eq!(cache.observed_len()?, 0);

    let batch_two = BTreeMap::from([
        (t1.clone(), cp_t1_g1.clone()),
        (t2.clone(), cp_t2_g1.clone()),
    ]);
    assert_eq!(
        cache.observe_verified_checkpoint_batch(&batch_two, &empty, 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    assert_eq!(cache.observed_len()?, 0);

    cache.observe_verified_checkpoint_batch(&batch_two, &empty, 2)?;
    assert_eq!(cache.observed_len()?, 2);

    // Regression against observed checkpoint fails closed without mutating cache.
    let regressed_t1 = DurableFloorAnchorCheckpoint {
        anchor_id: String::from("anchor-cache"),
        generation: 1,
        floors_state_digest: Sha256Digest::from_bytes([0x99; 32]),
        history_digest: Sha256Digest::from_bytes([0x21; 32]),
    };
    let bad_batch = BTreeMap::from([(t1.clone(), regressed_t1)]);
    assert!(matches!(
        cache.observe_verified_checkpoint_batch(&bad_batch, &empty, 2),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));

    // Monotonic upgrade succeeds in batch.
    let upgrade_batch = BTreeMap::from([(t1.clone(), cp_t1_g2.clone())]);
    cache.observe_verified_checkpoint_batch(&upgrade_batch, &empty, 2)?;
    assert_eq!(cache.observed_checkpoint(&t1)?, Some(cp_t1_g2));

    // Replace fails closed when exceeding capacity, succeeds when within capacity.
    assert_eq!(
        cache.replace_observed_checkpoints(&batch_two, 1),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1 })
    );
    let single = BTreeMap::from([(t2.clone(), cp_t2_g1.clone())]);
    cache.replace_observed_checkpoints(&single, 1)?;
    assert_eq!(cache.observed_len()?, 1);
    assert_eq!(cache.observed_checkpoint(&t2)?, Some(cp_t2_g1));
    assert!(cache.observed_checkpoint(&t1)?.is_none());
    Ok(())
}

#[test]
fn clock_regression_and_forward_jump_preserve_campaign_safety_halts_and_soak_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    use munio_kernel::gate::MAX_SOAK_FORWARD_JUMP_SECS;

    let t = tenant();
    let digest = default_content_digest();
    let max_jump_i64 = i64::try_from(MAX_SOAK_FORWARD_JUMP_SECS)?;
    let site_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: t.clone(),
            target_scope: String::from("site:clock-lab"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
        interval: WindowInterval {
            start_utc: 0,
            end_utc: 100_000_000,
        },
    };
    let registry = MaintenanceWindowRegistry {
        tenant_id: t.clone(),
        window_revision_id: String::from("win-clock-1"),
        windows: vec![site_window],
        endpoint_scope_memberships: memberships(&[
            ("ep-1", &["site:clock-lab"]),
            ("ep-2", &["site:clock-lab"]),
        ]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let registry_digest = compute_window_registry_digest(&registry)?;
    let recovery = valid_recovery_for_tenant_and_digest(t.clone(), None, digest)?;

    let build_camp =
        |id: &str, ledger: &mut EndpointExecutionLedger| -> Result<CampaignRevision, PatchError> {
            let policy = GatePolicy {
                min_success_rate: RationalThreshold {
                    numerator: 50,
                    denominator: 100,
                },
                max_failure_rate: Some(RationalThreshold {
                    numerator: 20,
                    denominator: 100,
                }),
                minimum_sample: 1,
                required_soak_secs: 60,
                max_evaluation_gap_secs: 600,
                default_signal_max_age_secs: 600,
                required_signals: vec![RequiredHealthSignal {
                    signal_id: String::from("crash-rate"),
                    max_age_secs: 600,
                }],
            };
            let tpl_canary = RingTemplate {
                name: String::from("canary"),
                gate_policy: policy,
                default_window_revision_id: String::from("win-clock-1"),
                default_window_registry_digest: registry_digest,
            };
            let tpl_broad = RingTemplate {
                name: String::from("broad"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-clock-1"),
                default_window_registry_digest: registry_digest,
            };
            let ring_specs = vec![
                RingBuildSpec {
                    template: tpl_canary,
                    wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2"])?],
                },
                RingBuildSpec {
                    template: tpl_broad,
                    wave_cohorts: vec![cohort_with_digest(&["ep-3"])?],
                },
            ];
            let mut camp = CampaignRevision::new(CampaignRevisionSpec {
                campaign_id: String::from(id),
                revision: 1,
                tenant_id: t.clone(),
                catalog_snapshot_id: String::from("snap-clock"),
                artifact_ids: BTreeSet::from([String::from("pkg-1")]),
                content_digest: digest,
                recovery_plan: recovery.clone(),
                ring_specs,
                strict_stop: true,
                now_secs: 1_000,
            })?;
            camp.activate_in_ledger(ledger)?;
            Ok(camp)
        };

    let scopes = BTreeSet::from([String::from("site:clock-lab")]);
    let env = ExecutionEnvironment::PersistentHost;
    let pw_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let pw_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let safety_ok = SafetyEvaluationInput {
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

    // 1. Non-halting clock regression & implausible forward jump fail closed without poisoning
    //    soak_clock, and pause + activate cleanly resets a skewed soak_clock.
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp = build_camp("camp-clock-recovery", &mut ledger)?;
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-1", 1, state)?;
    }
    let unstarted = BTreeMap::from([(String::from("ep-2"), UnstartedEndpointStatus::Pending)]);
    let pass_at = |ts: i64| {
        [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: ts,
        }]
    };

    // Initial evaluation seeds soak_clock at 5_000.
    let eval0 = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        5_000,
        &pass_at(5_000),
        &unstarted,
        "101112131415161718191a1b1c1d1e1f",
    )?;
    assert!(matches!(eval0.decision, GateDecision::Soaking { .. }));
    assert!(camp.rings()[0].soak_clock().is_some());

    // Regressed clock while healthy fails closed with ClockRegression and keeps soak_clock intact.
    assert_eq!(
        camp.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            4_999,
            &pass_at(4_999),
            &unstarted,
            "202122232425262728292a2b2c2d2e2f",
        ),
        Err(PatchError::Gate(GateError::ClockRegression))
    );
    assert_eq!(
        camp.rings()[0]
            .soak_clock()
            .map(|s| s.last_evaluated_at_secs),
        Some(5_000)
    );

    // Implausible forward jump fails closed with ClockForwardJump without poisoning soak_clock.
    let far_future = 5_000 + max_jump_i64 + 1;
    assert_eq!(
        camp.evaluate_active_ring_gate_from_ledger(
            &mut ledger,
            far_future,
            &pass_at(far_future),
            &unstarted,
            "303132333435363738393a3b3c3d3e3f",
        ),
        Err(PatchError::Gate(GateError::ClockForwardJump))
    );
    assert_eq!(
        camp.rings()[0]
            .soak_clock()
            .map(|s| s.last_evaluated_at_secs),
        Some(5_000)
    );

    // Pause + activate resets soak_clock in both campaign and ledger authority, allowing recovery
    // at an earlier corrected timestamp (e.g., 1_000 < 5_000).
    let paused_epoch = camp.pause_in_ledger(
        &mut ledger,
        1_000,
        String::from("404142434445464748494a4b4c4d4e4f"),
    )?;
    assert_eq!(paused_epoch, 2);
    assert!(camp.rings()[0].soak_clock().is_none());
    camp.activate_in_ledger(&mut ledger)?;
    let recovered_eval = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &pass_at(1_000),
        &unstarted,
        "505152535455565758595a5b5c5d5e5f",
    )?;
    assert!(matches!(
        recovered_eval.decision,
        GateDecision::Soaking { .. }
    ));
    assert_eq!(
        camp.rings()[0]
            .soak_clock()
            .map(|s| s.last_evaluated_at_secs),
        Some(1_000)
    );

    // 2. Under clock regression, explicit HealthPredicateFailed STILL halts, persists Halted in
    //    ledger authority, and causes admit_endpoint_execution_in_ledger to fail closed.
    let fail_regressed = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Fail),
        observed_at_secs: 900,
    }];
    let health_halt = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        900,
        &fail_regressed,
        &unstarted,
        "606162636465666768696a6b6c6d6e6f",
    )?;
    assert!(matches!(
        health_halt.decision,
        GateDecision::Halted {
            reason: GateHaltReason::HealthPredicateFailed,
        }
    ));
    assert_eq!(camp.state(), CampaignState::Halted);
    let admit_req = EndpointAdmissionRequest {
        tenant_id: t.clone(),
        endpoint_id: "ep-2",
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_revision: camp.revision(),
        lease_content_digest: camp.content_digest(),
        lease_epoch: camp.epoch(),
        endpoint_online: true,
        now_secs: 950,
        start_utc_secs: 960,
        max_duration_secs: 300,
        safe_stop_margin_secs: 100,
        window_registry: &registry,
        candidate_recovery_plan: &recovery,
        environment: &env,
        power_policy: &pw_policy,
        power_state: &pw_state,
        safety_input: &safety_ok,
    };
    assert!(matches!(
        camp.admit_endpoint_execution_in_ledger(&ledger, &admit_req),
        Err(PatchError::InvalidCampaignState { .. })
    ));

    // 3. Under BOTH clock regression and implausible forward jump, FailureThresholdExceeded STILL
    //    halts, persists Halted in ledger authority, and blocks admission.
    for (camp_id, skewed_now) in [
        ("camp-halt-regressed", 4_000_i64),
        ("camp-halt-forward-jump", 5_000 + max_jump_i64 + 100),
    ] {
        let mut l = EndpointExecutionLedger::new();
        let mut c = build_camp(camp_id, &mut l)?;
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut l, &c, "ep-1", "idem-ok", 1, state)?;
        }
        let _ = c.evaluate_active_ring_gate_from_ledger(
            &mut l,
            5_000,
            &pass_at(5_000),
            &unstarted,
            "707172737475767778797a7b7c7d7e7f",
        )?;
        // Now ep-2 fails terminally -> failure rate 50% > 20%.
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::FailedTerminal,
        ] {
            let _ = test_record_delivery(&mut l, &c, "ep-2", "idem-fail", 1, state)?;
        }
        let empty_unstarted = BTreeMap::new();
        let halt_eval = c.evaluate_active_ring_gate_from_ledger(
            &mut l,
            skewed_now,
            &pass_at(skewed_now),
            &empty_unstarted,
            "808182838485868788898a8b8c8d8e8f",
        )?;
        assert!(matches!(
            halt_eval.decision,
            GateDecision::Halted {
                reason: GateHaltReason::FailureThresholdExceeded,
            }
        ));
        assert_eq!(c.state(), CampaignState::Halted);
        assert!(matches!(
            c.admit_endpoint_execution_in_ledger(
                &l,
                &EndpointAdmissionRequest {
                    tenant_id: t.clone(),
                    endpoint_id: "ep-1",
                    idempotency_key: "idem-admit",
                    endpoint_scopes: &scopes,
                    lease_revision: c.revision(),
                    lease_content_digest: c.content_digest(),
                    lease_epoch: c.epoch(),
                    endpoint_online: true,
                    now_secs: 5_100,
                    start_utc_secs: 5_110,
                    max_duration_secs: 300,
                    safe_stop_margin_secs: 100,
                    window_registry: &registry,
                    candidate_recovery_plan: &recovery,
                    environment: &env,
                    power_policy: &pw_policy,
                    power_state: &pw_state,
                    safety_input: &safety_ok,
                },
            ),
            Err(PatchError::InvalidCampaignState { .. })
        ));
    }
    Ok(())
}

#[test]
fn retry_evidence_identities_tombstone_attempts_and_fail_dominant_rollups()
-> Result<(), Box<dyn std::error::Error>> {
    let t1 = tenant();
    let digest = default_content_digest();
    let signer = principal("svc:patch-evidence-rollup")?;
    let policy_digest = Sha256Digest::from_bytes([0x66; 32]);
    let keys = signer_keys("ev-rollup", 0x67);
    let auth = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &keys,
    }];
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);

    let mut ledger = EndpointExecutionLedger::new();
    let mut camp = build_active_campaign_with_params(
        "camp-retry-rollup",
        1,
        t1.clone(),
        digest,
        &[
            "ep-recovered",
            "ep-clean",
            "ep-reboot",
            "ep-applying",
            "ep-direct-rec",
        ],
    )?;

    // ep-recovered: fails on idem-1 (retry_ordinal 1, attempt 4), then succeeds on idem-2
    // (retry_ordinal 2, attempt 4).
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::FailedTerminal,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-recovered", "idem-1", 1, state)?;
    }
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-recovered", "idem-2", 1, state)?;
    }

    // ep-clean: single VerifiedSucceeded.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-clean", "idem-clean", 1, state)?;
    }

    // ep-reboot: RebootPending (unknown).
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::RebootPending,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-reboot", "idem-reboot", 1, state)?;
    }

    // ep-applying: in-progress Applying (unknown).
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-applying", "idem-applying", 1, state)?;
    }

    // ep-direct-rec: FailedTerminal before compaction, then RecoveredAfterFailure after compaction
    // on the same idempotency_key to verify tombstone attempt preservation and increment.
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::FailedTerminal,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-direct-rec", "idem-direct", 1, state)?;
    }

    let make_meta = |record_id: &'static str| ComplianceEvidenceMetadata {
        record_id,
        signer_id: &signer,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-16T12:00:00Z",
        framework: "CIS",
        framework_version: "8.1",
        control_id: "CIS-7.3",
    };

    // 1. Per-execution evidence for ep-recovered idem-1 vs idem-2 produces distinct check_ids
    //    carrying retry-1 / retry-2 and attempt-4, with fail vs pass status respectively.
    let rec_fail = ledger
        .get(
            &t1,
            "camp-retry-rollup",
            1,
            digest,
            "ep-recovered",
            "idem-1",
        )
        .ok_or(PatchError::InvalidCampaignState {
            reason: "missing idem-1",
        })?
        .clone();
    let rec_retry = ledger
        .get(
            &t1,
            "camp-retry-rollup",
            1,
            digest,
            "ep-recovered",
            "idem-2",
        )
        .ok_or(PatchError::InvalidCampaignState {
            reason: "missing idem-2",
        })?
        .clone();
    assert_eq!(rec_fail.retry_ordinal, 1);
    assert_eq!(rec_fail.attempt, 4);
    assert_eq!(rec_retry.retry_ordinal, 2);
    assert_eq!(rec_retry.attempt, 4);

    let emit_exec = |ledger: &EndpointExecutionLedger,
                     rec: &EndpointExecutionRecord,
                     record_id: &'static str|
     -> Result<String, PatchError> {
        let meta = make_meta(record_id);
        let payload =
            build_patch_compliance_evidence_signing_payload(rec, crypto.expected_suite, &meta)?;
        let env = sign_envelope(SignatureDomain::Evidence, payload, &keys)?;
        let emitted = emit_patch_compliance_evidence_from_ledger(
            ledger,
            &LedgerExecutionLookup {
                tenant_id: &rec.tenant_id,
                campaign_id: &rec.campaign_id,
                campaign_revision: rec.campaign_revision,
                content_digest: rec.content_digest,
                endpoint_id: &rec.endpoint_id,
                idempotency_key: &rec.idempotency_key,
            },
            &meta,
            &env,
            &auth,
            &crypto,
        )?;
        Ok(emitted.evidence().record().to_canonical_string()?)
    };

    let live_fail_json = emit_exec(&ledger, &rec_fail, "ev-exec-fail-live")?;
    let live_retry_json = emit_exec(&ledger, &rec_retry, "ev-exec-retry-live")?;
    assert!(live_fail_json.contains("patch-campaign:rev-1:epoch-1:retry-1:attempt-4:exec-"));
    assert!(live_fail_json.contains("\"status\":\"fail\""));
    assert!(live_fail_json.contains("\"status_id\":3"));
    assert!(live_retry_json.contains("patch-campaign:rev-1:epoch-1:retry-2:attempt-4:exec-"));
    assert!(live_retry_json.contains("\"status\":\"pass\""));
    assert!(live_retry_json.contains("\"status_id\":1"));
    assert_ne!(live_fail_json, live_retry_json);

    // 2. Per-endpoint fail-dominant rollup helper emits authoritative status across all states.
    let emit_rollup = |ledger: &EndpointExecutionLedger,
                       endpoint_id: &str,
                       record_id: &'static str|
     -> Result<String, PatchError> {
        let lookup = LedgerEndpointRollupLookup {
            tenant_id: &t1,
            campaign_id: "camp-retry-rollup",
            campaign_revision: 1,
            content_digest: digest,
            endpoint_id,
        };
        let meta = make_meta(record_id);
        let payload = build_patch_compliance_rollup_evidence_signing_payload(
            ledger,
            &lookup,
            crypto.expected_suite,
            &meta,
        )?;
        let env = sign_envelope(SignatureDomain::Evidence, payload, &keys)?;
        let emitted = emit_patch_compliance_rollup_evidence_from_ledger(
            ledger, &lookup, &meta, &env, &auth, &crypto,
        )?;
        assert_eq!(emitted.ocsf_projection().manifest.class_uid, Some(2003));
        Ok(emitted.evidence().record().to_canonical_string()?)
    };

    let rollup_rec_live = emit_rollup(&ledger, "ep-recovered", "ev-rollup-rec-live")?;
    assert!(rollup_rec_live.contains("patch-campaign-rollup:rev-1:epoch-1:executions-2:rollup-"));
    assert!(rollup_rec_live.contains("\"status\":\"fail\""));
    assert!(rollup_rec_live.contains("\"status_id\":3"));

    let rollup_clean_live = emit_rollup(&ledger, "ep-clean", "ev-rollup-clean-live")?;
    assert!(rollup_clean_live.contains("patch-campaign-rollup:rev-1:epoch-1:executions-1:rollup-"));
    assert!(rollup_clean_live.contains("\"status\":\"pass\""));
    assert!(rollup_clean_live.contains("\"status_id\":1"));

    let rollup_reboot_live = emit_rollup(&ledger, "ep-reboot", "ev-rollup-reboot-live")?;
    assert!(rollup_reboot_live.contains("\"status\":\"unknown\""));
    assert!(rollup_reboot_live.contains("\"status_id\":0"));

    let rollup_applying_live = emit_rollup(&ledger, "ep-applying", "ev-rollup-applying-live")?;
    assert!(rollup_applying_live.contains("\"status\":\"unknown\""));
    assert!(rollup_applying_live.contains("\"status_id\":0"));

    // 3. Compact terminal records and verify BOTH per-execution evidence (exact retry_ordinal and
    //    attempt) AND per-endpoint rollups remain identical and authoritative!
    assert_eq!(ledger.compact_terminal_records_for_tenant(&t1), 4);
    let compacted_fail_json = emit_exec(&ledger, &rec_fail, "ev-exec-fail-compacted")?;
    let compacted_retry_json = emit_exec(&ledger, &rec_retry, "ev-exec-retry-compacted")?;
    assert!(compacted_fail_json.contains("patch-campaign:rev-1:epoch-1:retry-1:attempt-4:exec-"));
    assert!(compacted_retry_json.contains("patch-campaign:rev-1:epoch-1:retry-2:attempt-4:exec-"));

    let rollup_rec_compacted = emit_rollup(&ledger, "ep-recovered", "ev-rollup-rec-compacted")?;
    assert!(
        rollup_rec_compacted.contains("patch-campaign-rollup:rev-1:epoch-1:executions-2:rollup-")
    );
    assert!(rollup_rec_compacted.contains("\"status\":\"fail\""));
    assert!(rollup_rec_compacted.contains("\"status_id\":3"));

    let rollup_clean_compacted = emit_rollup(&ledger, "ep-clean", "ev-rollup-clean-compacted")?;
    assert!(rollup_clean_compacted.contains("\"status\":\"pass\""));

    // Transition compacted FailedTerminal tombstone on ep-direct-rec -> RecoveredAfterFailure:
    // attempt MUST increment from 4 to 5, and both execution and rollup evidence MUST report fail.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-direct-rec",
            "idem-direct",
            1,
            EndpointExecutionState::RecoveredAfterFailure,
        )?,
        DeliveryOutcome::Transitioned
    );
    let rec_direct_after = EndpointExecutionRecord {
        tenant_id: t1.clone(),
        campaign_id: String::from("camp-retry-rollup"),
        campaign_revision: 1,
        content_digest: digest,
        endpoint_id: String::from("ep-direct-rec"),
        idempotency_key: String::from("idem-direct"),
        campaign_epoch: 1,
        retry_ordinal: 1,
        attempt: 5,
        admitted_window: default_admitted_window(),
        admitted_window_revision_id: String::from("win-rev-1"),
        admitted_window_registry_digest: Sha256Digest::from_bytes([0u8; 32]),
        state: EndpointExecutionState::RecoveredAfterFailure,
    };
    let direct_rec_json = emit_exec(&ledger, &rec_direct_after, "ev-exec-direct-rec")?;
    assert!(direct_rec_json.contains("patch-campaign:rev-1:epoch-1:retry-1:attempt-5:exec-"));
    assert!(direct_rec_json.contains("\"status\":\"fail\""));
    assert!(direct_rec_json.contains("\"status_id\":3"));

    let rollup_direct_rec = emit_rollup(&ledger, "ep-direct-rec", "ev-rollup-direct-rec")?;
    assert!(rollup_direct_rec.contains("patch-campaign-rollup:rev-1:epoch-1:executions-1:rollup-"));
    assert!(rollup_direct_rec.contains("\"status\":\"fail\""));
    assert!(rollup_direct_rec.contains("\"status_id\":3"));

    // 4. Negative validation on invalid per-execution & rollup fields fails closed.
    let meta = make_meta("ev-invalid");
    let mut bad_retry = rec_fail.clone();
    bad_retry.retry_ordinal = 0;
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(&bad_retry, crypto.expected_suite, &meta),
        Err(PatchError::InvalidField {
            field: "retry_ordinal",
        })
    );
    let mut bad_attempt = rec_fail.clone();
    bad_attempt.attempt = 0;
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(&bad_attempt, crypto.expected_suite, &meta),
        Err(PatchError::InvalidField { field: "attempt" })
    );
    let mut bad_idem_empty = rec_fail.clone();
    bad_idem_empty.idempotency_key = String::from("   ");
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            &bad_idem_empty,
            crypto.expected_suite,
            &meta
        ),
        Err(PatchError::InvalidField {
            field: "idempotency_key",
        })
    );
    let mut exact_idem_max = rec_fail.clone();
    exact_idem_max.idempotency_key = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES);
    assert!(
        build_patch_compliance_evidence_signing_payload(
            &exact_idem_max,
            crypto.expected_suite,
            &meta,
        )
        .is_ok()
    );
    let mut bad_idem_long = rec_fail.clone();
    bad_idem_long.idempotency_key = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES + 1);
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(
            &bad_idem_long,
            crypto.expected_suite,
            &meta
        ),
        Err(PatchError::InvalidField {
            field: "idempotency_key",
        })
    );
    let mut exact_ep_max = rec_fail.clone();
    exact_ep_max.endpoint_id = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES);
    assert!(
        build_patch_compliance_evidence_signing_payload(
            &exact_ep_max,
            crypto.expected_suite,
            &meta
        )
        .is_ok()
    );
    let mut bad_ep = rec_fail.clone();
    bad_ep.endpoint_id = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES + 1);
    assert_eq!(
        build_patch_compliance_evidence_signing_payload(&bad_ep, crypto.expected_suite, &meta),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );

    // Rollup rejects zero revision, invalid campaign_id, and missing endpoint.
    assert_eq!(
        build_patch_compliance_rollup_evidence_signing_payload(
            &ledger,
            &LedgerEndpointRollupLookup {
                tenant_id: &t1,
                campaign_id: "camp-retry-rollup",
                campaign_revision: 0,
                content_digest: digest,
                endpoint_id: "ep-recovered",
            },
            crypto.expected_suite,
            &meta,
        ),
        Err(PatchError::InvalidField {
            field: "campaign_revision",
        })
    );
    assert_eq!(
        build_patch_compliance_rollup_evidence_signing_payload(
            &ledger,
            &LedgerEndpointRollupLookup {
                tenant_id: &t1,
                campaign_id: "camp-retry-rollup",
                campaign_revision: 1,
                content_digest: digest,
                endpoint_id: "ep-missing",
            },
            crypto.expected_suite,
            &meta,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "no execution records found for endpoint rollup in ledger",
        })
    );

    // 5. Complete remaining in-progress executions, then prune the retired campaign and confirm
    //    endpoint_execution_ordinals and rollup data are cleaned up.
    let _ = test_record_delivery(
        &mut ledger,
        &camp,
        "ep-reboot",
        "idem-reboot",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    let _ = test_record_delivery(
        &mut ledger,
        &camp,
        "ep-applying",
        "idem-applying",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    let _ = camp.halt_in_ledger(
        &mut ledger,
        2_000,
        String::from("909192939495969798999a9b9c9d9e9f"),
    )?;
    assert_eq!(ledger.prune_retired_campaign(&camp)?, 6);
    assert_eq!(
        build_patch_compliance_rollup_evidence_signing_payload(
            &ledger,
            &LedgerEndpointRollupLookup {
                tenant_id: &t1,
                campaign_id: "camp-retry-rollup",
                campaign_revision: 1,
                content_digest: digest,
                endpoint_id: "ep-recovered",
            },
            crypto.expected_suite,
            &meta,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "no execution records found for endpoint rollup in ledger",
        })
    );
    Ok(())
}

#[test]
fn reclaim_retired_campaign_cleans_only_matching_execution_ordinals()
-> Result<(), Box<dyn std::error::Error>> {
    let t_a = TenantId::from_bytes([0x11; 16]);
    let t_b = TenantId::from_bytes([0x33; 16]);
    let digest = default_content_digest();

    // Case 1: Pruning (t_a, "camp-a", rev 1) removes only its execution ordinal while retaining
    // immediately adjacent (t_a, "camp-b", rev 1) and (t_b, "camp-a", rev 1).
    let mut ledger = EndpointExecutionLedger::new();
    let mut camp_a1 =
        build_active_campaign_with_params("camp-a", 1, t_a.clone(), digest, &["ep-1"])?;
    let camp_b1 = build_active_campaign_with_params("camp-b", 1, t_a.clone(), digest, &["ep-1"])?;
    let camp_tb1 = build_active_campaign_with_params("camp-a", 1, t_b.clone(), digest, &["ep-1"])?;
    for camp in [&camp_a1, &camp_b1, &camp_tb1] {
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::FailedTerminal,
        ] {
            let _ = test_record_delivery(&mut ledger, camp, "ep-1", "idem-1", 1, state)?;
        }
    }
    assert_eq!(ledger.retained_execution_ordinal_count(), 3);

    let _ = camp_a1.halt_in_ledger(&mut ledger, 2_000, NONCE_A.to_owned())?;
    let _ = ledger.prune_retired_campaign(&camp_a1)?;
    assert_eq!(ledger.retained_execution_ordinal_count(), 2);

    let _ = test_record_delivery(
        &mut ledger,
        &camp_b1,
        "ep-1",
        "idem-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    let rec_b1 = ledger
        .get(&t_a, "camp-b", 1, digest, "ep-1", "idem-2")
        .ok_or(PatchError::InvalidCampaignState {
            reason: "missing camp-b retry",
        })?;
    assert_eq!(rec_b1.retry_ordinal, 2);

    // Case 2: Pruning (t_a, "camp-a", rev 1) retains newer rev 2 of the same campaign, and then
    // pruning rev 2 removes only t_a's ordinal while retaining immediately adjacent t_b's ordinal.
    let mut ledger2 = EndpointExecutionLedger::new();
    let mut c_a1 = build_active_campaign_with_params("camp-a", 1, t_a.clone(), digest, &["ep-1"])?;
    let mut c_a2 = build_active_campaign_with_params("camp-a", 2, t_a.clone(), digest, &["ep-1"])?;
    let c_tb1 = build_active_campaign_with_params("camp-a", 1, t_b.clone(), digest, &["ep-1"])?;
    for camp in [&c_a1, &c_a2, &c_tb1] {
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::FailedTerminal,
        ] {
            let _ = test_record_delivery(&mut ledger2, camp, "ep-1", "idem-1", 1, state)?;
        }
    }
    assert_eq!(ledger2.retained_execution_ordinal_count(), 3);

    let _ = c_a1.halt_in_ledger(&mut ledger2, 2_000, NONCE_B.to_owned())?;
    let _ = ledger2.prune_retired_campaign(&c_a1)?;
    assert_eq!(ledger2.retained_execution_ordinal_count(), 2);

    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::FailedTerminal,
    ] {
        let _ = test_record_delivery(&mut ledger2, &c_a2, "ep-1", "idem-2", 1, state)?;
    }
    let rec_a2 = ledger2
        .get(&t_a, "camp-a", 2, digest, "ep-1", "idem-2")
        .ok_or(PatchError::InvalidCampaignState {
            reason: "missing camp-a rev 2 retry",
        })?;
    assert_eq!(rec_a2.retry_ordinal, 2);

    let _ = c_a2.halt_in_ledger(&mut ledger2, 2_001, NONCE_C.to_owned())?;
    let _ = ledger2.prune_retired_campaign(&c_a2)?;
    assert_eq!(ledger2.retained_execution_ordinal_count(), 1);

    let _ = test_record_delivery(
        &mut ledger2,
        &c_tb1,
        "ep-1",
        "idem-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    let rec_tb1 = ledger2
        .get(&t_b, "camp-a", 1, digest, "ep-1", "idem-2")
        .ok_or(PatchError::InvalidCampaignState {
            reason: "missing t_b camp-a retry",
        })?;
    assert_eq!(rec_tb1.retry_ordinal, 2);
    Ok(())
}

#[test]
fn migrate_durable_floor_anchor_transfers_externally_sealed_tenants() -> Result<(), PatchError> {
    struct ListFaultAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        fail_list: std::sync::atomic::AtomicBool,
        extra_missing_tenant: std::sync::Mutex<Option<TenantId>>,
        override_checkpoint: std::sync::Mutex<Option<(TenantId, DurableFloorAnchorCheckpoint)>>,
    }
    impl DurableRetiredFloorAnchor for ListFaultAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if let Ok(guard) = self.override_checkpoint.lock()
                && let Some((ref target, ref cp)) = *guard
                && target == tenant_id
            {
                return Ok(Some(cp.clone()));
            }
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            self.inner.export_tenant_floors(tenant_id)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            if self.fail_list.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected tenant listing error",
                });
            }
            let mut tenants = self.inner.list_sealed_tenants()?;
            if let Ok(guard) = self.extra_missing_tenant.lock()
                && let Some(ref extra) = *guard
            {
                tenants.insert(extra.clone());
            }
            Ok(tenants)
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t_local = TenantId::from_bytes([0x61; 16]);
    let t_external = TenantId::from_bytes([0x62; 16]);
    let t_ghost = TenantId::from_bytes([0x63; 16]);
    let digest = default_content_digest();

    // Case 1: Fresh ledger with zero locally tracked checkpoints migrates a shared anchor that
    // already holds externally sealed floors for `t_external`.
    let shared_src = Arc::new(ListFaultAnchor {
        inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id("anchor-shared-src")?,
        fail_list: std::sync::atomic::AtomicBool::new(false),
        extra_missing_tenant: std::sync::Mutex::new(None),
        override_checkpoint: std::sync::Mutex::new(None),
    });
    let real_ext_cp = shared_src
        .inner
        .seal_reclaimed_floors(&t_external, &[(String::from("camp-ext"), 7)])?;
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t_external.clone(), "camp-ext", 7);

    let mut fresh_ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&shared_src) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // Listing error fails closed without cutting over.
    shared_src
        .fail_list
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let dst_empty_mig = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-shared-dst",
    )?);
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_empty_mig) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor tenant listing failed",
        })
    );
    shared_src
        .fail_list
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Listed tenant with missing checkpoint fails closed.
    if let Ok(mut guard) = shared_src.extra_missing_tenant.lock() {
        *guard = Some(t_ghost);
    }
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_empty_mig) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor omitted checkpoint for listed sealed tenant",
        })
    );
    if let Ok(mut guard) = shared_src.extra_missing_tenant.lock() {
        *guard = None;
    }

    // Externally sealed tenant with valid checkpoint but mismatched anchor_id fails closed.
    let mut wrong_id_cp = real_ext_cp.clone();
    wrong_id_cp.anchor_id = String::from("wrong-anchor-id");
    if let Ok(mut guard) = shared_src.override_checkpoint.lock() {
        *guard = Some((t_external.clone(), wrong_id_cp));
    }
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_empty_mig) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor reported invalid checkpoint",
        })
    );

    // Externally sealed tenant with matching anchor_id but invalid checkpoint (generation == 0)
    // also fails closed.
    let mut invalid_gen_cp = real_ext_cp;
    invalid_gen_cp.generation = 0;
    if let Ok(mut guard) = shared_src.override_checkpoint.lock() {
        *guard = Some((t_external.clone(), invalid_gen_cp));
    }
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_empty_mig) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor reported invalid checkpoint",
        })
    );
    if let Ok(mut guard) = shared_src.override_checkpoint.lock() {
        *guard = None;
    }

    // Same anchor_id is rejected even when no local checkpoints are pinned.
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&shared_src) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );

    // Clean migration copies `t_external` into `dst_empty_mig` and enforces it after cutover.
    fresh_ledger.migrate_durable_floor_anchor(
        Arc::clone(&dst_empty_mig) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(
        dst_empty_mig.anchored_floor(&t_external, "camp-ext")?,
        Some(7)
    );
    assert!(
        fresh_ledger
            .durable_floor_anchor_checkpoint(&t_external)
            .is_none()
    );

    // Archive regression for `t_external` is now caught against `dst_empty_mig` after cutover.
    archive.insert(t_external.clone(), "camp-ext", 3);
    let regressed_camp =
        build_active_campaign_with_params("camp-ext", 5, t_external.clone(), digest, &["ep-1"])?;
    assert_eq!(
        fresh_ledger.validate_campaign_capacity(&regressed_camp, 1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    // Once the archive matches the migrated floor (7), presenting revision 5 is rejected as retired.
    archive.insert(t_external.clone(), "camp-ext", 7);
    assert_eq!(
        fresh_ledger.validate_campaign_capacity(&regressed_camp, 1),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-ext"),
            presented_revision: 5,
            retired_high_water_mark: 7,
        })
    );

    // Case 2: Ledger with max_anchored_tenants == 1 and 1 locally pinned tenant (`t_local`)
    // migrates BOTH `t_local` and externally sealed `t_external` without tripping local capacity.
    let src2 = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mixed-src",
    )?);
    let _ = src2.seal_reclaimed_floors(&t_external, &[(String::from("camp-ext-2"), 4)])?;
    let archive2 = Arc::new(TestRetiredArchive::new());
    archive2.insert(t_local.clone(), "camp-loc", 2);
    archive2.insert(t_external.clone(), "camp-ext-2", 4);
    let mut mixed_ledger = EndpointExecutionLedger::new()
        .with_max_anchored_tenants(1)?
        .with_retired_campaign_archive(Arc::clone(&archive2) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&src2) as Arc<dyn DurableRetiredFloorAnchor>)?;
    mixed_ledger.record_retired_revision_high_water_mark(t_local.clone(), "camp-loc", 2)?;
    let _ = mixed_ledger
        .reclaim_archived_retired_markers(&[(t_local.clone(), String::from("camp-loc"))])?;
    let _ = mixed_ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
        t_local.clone(),
        String::from("camp-loc"),
    )])?;

    let dst2 = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-mixed-dst",
    )?);
    mixed_ledger
        .migrate_durable_floor_anchor(Arc::clone(&dst2) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(dst2.anchored_floor(&t_local, "camp-loc")?, Some(2));
    assert_eq!(dst2.anchored_floor(&t_external, "camp-ext-2")?, Some(4));
    assert_eq!(mixed_ledger.anchored_tenant_count(), 1);
    assert_eq!(
        mixed_ledger
            .durable_floor_anchor_checkpoint(&t_local)
            .map(|cp| cp.anchor_id.as_str()),
        Some("anchor-mixed-dst")
    );
    Ok(())
}

#[test]
fn reconcile_deferred_safety_stop_bindings_evicts_retired_and_preserves_active()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x77; 16]);
    let digest = default_content_digest();
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(FaultyDurableFloorAnchor::new("anchor-reconcile")?);

    // Pre-retire `camp-old` rev 3 in archive (not in local ledger RAM) so a fresh ledger must
    // consult the archive to know rev 3 is retired.
    archive.insert(t.clone(), "camp-old", 3);
    // Pre-retire `camp-anchored` rev 5 in both archive and durable anchor.
    archive.insert(t.clone(), "camp-anchored", 5);
    let _ = anchor
        .inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-anchored"), 5)])?;

    let mut ledger = EndpointExecutionLedger::new()
        .with_campaign_authority_limits(4, 3)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // No-op when nothing is deferred.
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 0);
    assert_eq!(ledger.reconcile_deferred_safety_stop_bindings()?, 0);

    // Outage: archive fails lookups; safety stops succeed for both a retired revision (`camp-old`
    // rev 3) and a genuinely active revision (`camp-live` rev 1), queuing both as deferred.
    archive.set_fail(true);
    let mut c_old = build_active_campaign_with_params("camp-old", 3, t.clone(), digest, &["ep-1"])?;
    let mut c_live =
        build_active_campaign_with_params("camp-live", 1, t.clone(), digest, &["ep-1"])?;
    let _ = c_old.halt_in_ledger(&mut ledger, 1_500, NONCE_A.to_owned())?;
    let _ = c_live.halt_in_ledger(&mut ledger, 1_501, NONCE_B.to_owned())?;
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 2);
    assert_eq!(ledger.tenant_campaign_authority_count(&t), 2);

    // Anchor outage while archive reads succeed also queues deferred binding when anchor lookup
    // fails for `camp-anchored` rev 4 (archive temporarily regressed to rev 2 while anchor holds 5).
    archive.set_fail(false);
    archive.insert(t.clone(), "camp-anchored", 2);
    anchor.set_faults(AnchorFaults {
        fail_anchored_floor: true,
        ..AnchorFaults::default()
    });
    let mut c_anchored =
        build_active_campaign_with_params("camp-anchored", 4, t.clone(), digest, &["ep-1"])?;
    let _ = c_anchored.pause_in_ledger(&mut ledger, 1_502, NONCE_C.to_owned())?;
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 3);
    assert_eq!(ledger.tenant_campaign_authority_count(&t), 3);

    // Reconciling while anchor is still broken fails closed without mutating any binding.
    assert!(matches!(
        ledger.reconcile_deferred_safety_stop_bindings(),
        Err(PatchError::RetiredCampaignArchiveFailed { .. })
    ));
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 3);
    assert_eq!(ledger.tenant_campaign_authority_count(&t), 3);

    // Reconciling while archive is still regressed below anchor (2 < 5) also fails closed.
    anchor.set_faults(AnchorFaults::default());
    assert_eq!(
        ledger.reconcile_deferred_safety_stop_bindings(),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
        })
    );
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 3);

    // Once both archive and anchor recover cleanly, reconcile evicts the 2 retired bindings
    // (`camp-old` rev 3 and `camp-anchored` rev 4), restores per-tenant authority quota, and
    // preserves the confirmed-active safety-stop binding (`camp-live` rev 1).
    archive.insert(t.clone(), "camp-anchored", 5);
    let evicted = ledger.reconcile_deferred_safety_stop_bindings()?;
    assert_eq!(evicted, 2);
    assert_eq!(ledger.deferred_safety_stop_binding_count(), 0);
    assert_eq!(ledger.tenant_campaign_authority_count(&t), 1);

    // The active campaign's safety-stop halt remains enforced against stale pre-halt clones.
    let stale_live =
        build_active_campaign_with_params("camp-live", 1, t.clone(), digest, &["ep-1"])?;
    assert!(matches!(
        ledger.validate_campaign_capacity(&stale_live, 1),
        Err(PatchError::StaleCampaignEpoch { .. } | PatchError::InvalidCampaignState { .. })
    ));

    // A fresh active campaign now fits comfortably inside the restored per-tenant authority quota.
    let fresh_camp = build_active_campaign_with_params("camp-fresh", 1, t, digest, &["ep-1"])?;
    assert_eq!(ledger.validate_campaign_capacity(&fresh_camp, 1)?, 1);
    Ok(())
}

#[test]
fn reconcile_deferred_safety_stop_bindings_prunes_only_unreferenced_revision_digests()
-> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0x11; 16]);
    let t2 = TenantId::from_bytes([0x22; 16]);
    let digest = default_content_digest();
    let target_key = (t1.clone(), String::from("camp-a"), 1u64);

    // Neighbor cases: an active execution record OR reservation for a different revision,
    // different campaign, or different tenant must NOT prevent pruning `(t1, "camp-a", 1)` from
    // `revision_digests` upon retirement reconciliation.
    for use_reservation in [false, true] {
        for (neighbor_tenant, neighbor_camp, neighbor_rev) in [
            (t1.clone(), "camp-a", 2u64),
            (t1.clone(), "camp-b", 1u64),
            (t2.clone(), "camp-a", 1u64),
        ] {
            let archive = Arc::new(TestRetiredArchive::new());
            let mut ledger = EndpointExecutionLedger::new().with_retired_campaign_archive(
                Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>,
            )?;
            let neighbor = build_active_campaign_with_params(
                neighbor_camp,
                neighbor_rev,
                neighbor_tenant,
                digest,
                &["ep-1"],
            )?;
            if use_reservation {
                let _ = ledger.admit_campaign(&neighbor, 1)?;
            } else {
                let _ = test_record_delivery(
                    &mut ledger,
                    &neighbor,
                    "ep-1",
                    "k-neighbor",
                    neighbor.epoch(),
                    EndpointExecutionState::Queued,
                )?;
            }

            let neighbor_key = (
                neighbor.tenant_id().clone(),
                neighbor.campaign_id().to_owned(),
                neighbor.revision(),
            );
            archive.insert(t1.clone(), "camp-a", 1);
            archive.set_fail(true);
            let mut retired_target =
                build_active_campaign_with_params("camp-a", 1, t1.clone(), digest, &["ep-1"])?;
            let _ = retired_target.halt_in_ledger(&mut ledger, 1_500, NONCE_A.to_owned())?;
            assert!(ledger.revision_digests.contains_key(&target_key));

            archive.set_fail(false);
            assert_eq!(ledger.reconcile_deferred_safety_stop_bindings()?, 1);
            assert!(
                !ledger.revision_digests.contains_key(&target_key),
                "unrelated neighbor should not keep retired target revision_digests entry alive"
            );
            assert!(
                ledger.revision_digests.contains_key(&neighbor_key),
                "reconciling retired target must preserve unrelated neighbor revision_digests"
            );
        }
    }

    // Verified-activation cases: once `(t1, "camp-a", 1)` is verified active and backed by a live
    // execution record, compacted terminal tombstone, or campaign reservation, its deferred
    // binding is cleared and its `revision_digests` entry remains intact across reconciliation.
    #[derive(Clone, Copy)]
    enum RetentionMode {
        Record,
        Tombstone,
        Reservation,
    }
    for mode in [
        RetentionMode::Record,
        RetentionMode::Tombstone,
        RetentionMode::Reservation,
    ] {
        let archive = Arc::new(TestRetiredArchive::new());
        let mut ledger = EndpointExecutionLedger::new().with_retired_campaign_archive(
            Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>,
        )?;
        archive.set_fail(true);
        let mut target =
            build_active_campaign_with_params("camp-a", 1, t1.clone(), digest, &["ep-1"])?;
        let _ = target.pause_in_ledger(&mut ledger, 1_500, NONCE_A.to_owned())?;
        assert_eq!(ledger.deferred_safety_stop_binding_count(), 1);

        archive.set_fail(false);
        target.activate_in_ledger(&mut ledger)?;
        assert_eq!(ledger.deferred_safety_stop_binding_count(), 0);
        match mode {
            RetentionMode::Record => {
                let _ = test_record_delivery(
                    &mut ledger,
                    &target,
                    "ep-1",
                    "k-live",
                    target.epoch(),
                    EndpointExecutionState::Queued,
                )?;
            }
            RetentionMode::Tombstone => {
                for state in [
                    EndpointExecutionState::Queued,
                    EndpointExecutionState::Dispatched,
                    EndpointExecutionState::Applying,
                    EndpointExecutionState::VerifiedSucceeded,
                ] {
                    let _ = test_record_delivery(
                        &mut ledger,
                        &target,
                        "ep-1",
                        "k-done",
                        target.epoch(),
                        state,
                    )?;
                }
                assert_eq!(ledger.compact_terminal_records_for_tenant(&t1), 1);
                assert!(ledger.records.is_empty());
                assert_eq!(ledger.tombstone_count(), 1);
            }
            RetentionMode::Reservation => {
                let _ = ledger.admit_campaign(&target, 1)?;
                assert!(ledger.records.is_empty());
                assert_eq!(ledger.tombstone_count(), 0);
            }
        }

        assert_eq!(ledger.reconcile_deferred_safety_stop_bindings()?, 0);
        assert!(
            ledger.revision_digests.contains_key(&target_key),
            "verified active revision_digests entry must be preserved"
        );
    }
    Ok(())
}

#[test]
fn prior_and_cumulative_failure_breakers_override_malformed_health_signals_in_ledger_gate()
-> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0x71; 16]);
    let digest = Sha256Digest::from_bytes([0x72; 32]);
    let gate_policy = GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 3,
            denominator: 4,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 1,
            denominator: 10,
        }),
        minimum_sample: 2,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("crash-rate"),
            max_age_secs: 600,
        }],
    };
    let tpl_canary = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy.clone(),
        default_window_revision_id: String::from("win-rev-1"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa1; 32]),
    };
    let tpl_broad = RingTemplate {
        name: String::from("broad"),
        gate_policy,
        default_window_revision_id: String::from("win-rev-2"),
        default_window_registry_digest: Sha256Digest::from_bytes([0xa2; 32]),
    };
    let recovery = valid_recovery_for_tenant_and_digest(t1.clone(), None, digest)?;
    let mut campaign = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-breaker-over-signals"),
        revision: 1,
        tenant_id: t1,
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: digest,
        recovery_plan: recovery,
        ring_specs: vec![
            RingBuildSpec {
                template: tpl_canary,
                wave_cohorts: vec![cohort_with_digest(&["ep-1", "ep-2", "ep-3", "ep-4"])?],
            },
            RingBuildSpec {
                template: tpl_broad,
                wave_cohorts: vec![cohort_with_digest(&["ep-5", "ep-6"])?],
            },
        ],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    campaign.activate()?;

    let mut ledger = EndpointExecutionLedger::new();
    for ep in ["ep-1", "ep-2", "ep-3"] {
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
            EndpointExecutionState::VerifiedSucceeded,
        ] {
            let _ = test_record_delivery(&mut ledger, &campaign, ep, ep, campaign.epoch(), state)?;
        }
    }
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::RebootPending,
    ] {
        let _ = test_record_delivery(
            &mut ledger,
            &campaign,
            "ep-4",
            "ep-4",
            campaign.epoch(),
            state,
        )?;
    }

    let ok_sig_1 = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let soak = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &ok_sig_1,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert!(matches!(soak.decision, GateDecision::Soaking { .. }));

    let ok_sig_2 = [HealthSignalObservation {
        signal_id: "crash-rate",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_060,
    }];
    let promote = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_060,
        &ok_sig_2,
        &BTreeMap::new(),
        "11112222333344445555666677778888",
    )?;
    assert!(matches!(promote.decision, GateDecision::Promote { .. }));
    assert_eq!(campaign.active_ring_index(), 1);

    // Late failure on ep-4 from the already-promoted wave trips the prior-wave failure breaker.
    let _ = test_record_delivery(
        &mut ledger,
        &campaign,
        "ep-4",
        "ep-4",
        campaign.epoch(),
        EndpointExecutionState::FailedTerminal,
    )?;

    // Malformed health signal list (invalid signal_id) must NOT suppress the safety halt.
    let malformed_signals = [HealthSignalObservation {
        signal_id: "bad signal id!",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let halt_eval = campaign.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &malformed_signals,
        &BTreeMap::new(),
        "aaaa1111bbbb2222cccc3333dddd4444",
    )?;
    assert_eq!(
        halt_eval.decision,
        GateDecision::Halted {
            reason: GateHaltReason::FailureThresholdExceeded,
        }
    );
    assert_eq!(campaign.state(), CampaignState::Halted);
    Ok(())
}

#[test]
fn external_archive_retirement_allows_active_endpoints_to_drain_before_reclaim_and_next_revision()
-> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0x73; 16]);
    let digest_r1 = Sha256Digest::from_bytes([0x74; 32]);
    let digest_r2 = Sha256Digest::from_bytes([0x75; 32]);
    let archive = Arc::new(TestRetiredArchive::new());
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;

    let rev1 = build_active_campaign_with_params(
        "camp-drain",
        1,
        t1.clone(),
        digest_r1,
        &["ep-1", "ep-2"],
    )?;
    let _ = ledger.admit_campaign(&rev1, 2)?;
    for (ep, idem) in [("ep-1", "k-ep1"), ("ep-2", "k-ep2")] {
        for state in [
            EndpointExecutionState::Queued,
            EndpointExecutionState::Dispatched,
            EndpointExecutionState::Applying,
        ] {
            let _ = test_record_delivery(&mut ledger, &rev1, ep, idem, rev1.epoch(), state)?;
        }
    }

    // External retired archive HWM overtakes active revision 1 while ep-1 and ep-2 are Applying.
    archive.insert(t1.clone(), "camp-drain", 1);

    // Non-terminal transition on an already-tracked execution MUST still fail closed as retired.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1,
            "ep-1",
            "k-ep1",
            rev1.epoch(),
            EndpointExecutionState::RebootPending,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-drain"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );

    // Unknown idempotency key (even terminal) on retired revision 1 MUST fail closed as retired.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1,
            "ep-1",
            "k-unknown",
            rev1.epoch(),
            EndpointExecutionState::FailedTerminal,
        ),
        Err(PatchError::CampaignRevisionRetired {
            campaign_id: String::from("camp-drain"),
            presented_revision: 1,
            retired_high_water_mark: 1,
        })
    );

    // Existing tracked active executions drain cleanly to terminal states, releasing endpoint locks.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1,
            "ep-1",
            "k-ep1",
            rev1.epoch(),
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Transitioned
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1,
            "ep-1",
            "k-ep1",
            rev1.epoch(),
            EndpointExecutionState::VerifiedSucceeded,
        )?,
        DeliveryOutcome::Deduplicated
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev1,
            "ep-2",
            "k-ep2",
            rev1.epoch(),
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Transitioned
    );

    // Reclaim covered retired revision 1 after all tracked executions drained to terminal states.
    assert_eq!(
        ledger.reclaim_covered_retired_revisions(&t1, "camp-drain")?,
        2
    );
    assert_eq!(ledger.len(), 0);

    // Revision 2 admits and dispatches both ep-1 and ep-2 cleanly without ConcurrentEndpointExecution.
    let rev2 =
        build_active_campaign_with_params("camp-drain", 2, t1, digest_r2, &["ep-1", "ep-2"])?;
    let _ = ledger.admit_campaign(&rev2, 2)?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev2,
            "ep-1",
            "k-r2-ep1",
            rev2.epoch(),
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &rev2,
            "ep-2",
            "k-r2-ep2",
            rev2.epoch(),
            EndpointExecutionState::Queued,
        )?,
        DeliveryOutcome::AcceptedNew
    );
    Ok(())
}

#[test]
fn compliance_evidence_emitters_return_verified_policy_decision_across_all_entry_points()
-> Result<(), PatchError> {
    let t1 = tenant();
    let digest = default_content_digest();
    let policy_digest = Sha256Digest::from_bytes([0x76; 32]);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let signer = principal("svc:policy-decision-emitter")?;
    let keys = signer_keys("policy-decision-emitter", 0x97);
    let auth = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &signer,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &keys,
    }];
    let camp = build_active_campaign_with_params(
        "camp-policy-decision",
        1,
        t1.clone(),
        digest,
        &["ep-1"],
    )?;
    let mut ledger = EndpointExecutionLedger::new();
    for state in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", "idem-pd-1", camp.epoch(), state)?;
    }

    let expected_decision = munio_crypto::registry::PolicyDecision {
        profile: CryptoProfile::HybridDefenseInDepth,
        suite: munio_crypto::registry::SuiteId::Mns3Ed25519MlDsa65Slh192s,
        assurance_label: munio_crypto::registry::AssuranceLabel::FullDiversity,
        crypto_reduced_family_diversity: false,
    };

    let Some(record) = ledger.get(&t1, "camp-policy-decision", 1, digest, "ep-1", "idem-pd-1")
    else {
        return Err(PatchError::InvalidCampaignState {
            reason: "expected recorded execution",
        });
    };
    let meta_direct = ComplianceEvidenceMetadata {
        record_id: "ev-pd-direct",
        signer_id: &signer,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-17T06:00:00Z",
        framework: "CIS",
        framework_version: "8.1",
        control_id: "CIS-7.3",
    };
    let direct_payload = build_patch_compliance_evidence_signing_payload(
        record,
        crypto.expected_suite,
        &meta_direct,
    )?;
    let direct_env = sign_envelope(SignatureDomain::Evidence, direct_payload, &keys)?;
    let emitted_direct =
        emit_patch_compliance_evidence(record, &meta_direct, &direct_env, &auth, &crypto)?;
    assert_eq!(emitted_direct.policy_decision(), expected_decision);
    assert_eq!(emitted_direct.policy_decision().warning(), None);
    let (ev1, ocsf1, dec1) = emitted_direct.into_parts();
    assert_eq!(ev1.record_id(), "ev-pd-direct");
    assert_eq!(ocsf1.manifest.class_uid, Some(2003));
    assert_eq!(dec1, expected_decision);

    let lookup = LedgerExecutionLookup {
        tenant_id: &t1,
        campaign_id: "camp-policy-decision",
        campaign_revision: 1,
        content_digest: digest,
        endpoint_id: "ep-1",
        idempotency_key: "idem-pd-1",
    };
    let emitted_ledger = emit_patch_compliance_evidence_from_ledger(
        &ledger,
        &lookup,
        &meta_direct,
        &direct_env,
        &auth,
        &crypto,
    )?;
    assert_eq!(emitted_ledger.policy_decision(), expected_decision);
    assert_eq!(emitted_ledger.policy_decision().warning(), None);
    let (ev2, ocsf2, dec2) = emitted_ledger.into_parts();
    assert_eq!(ev2.record_id(), "ev-pd-direct");
    assert_eq!(ocsf2.manifest.class_uid, Some(2003));
    assert_eq!(dec2, expected_decision);

    let rollup_lookup = LedgerEndpointRollupLookup {
        tenant_id: &t1,
        campaign_id: "camp-policy-decision",
        campaign_revision: 1,
        content_digest: digest,
        endpoint_id: "ep-1",
    };
    let meta_rollup = ComplianceEvidenceMetadata {
        record_id: "ev-pd-rollup",
        signer_id: &signer,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-17T06:00:00Z",
        framework: "CIS",
        framework_version: "8.1",
        control_id: "CIS-7.3",
    };
    let rollup_payload = build_patch_compliance_rollup_evidence_signing_payload(
        &ledger,
        &rollup_lookup,
        crypto.expected_suite,
        &meta_rollup,
    )?;
    let rollup_env = sign_envelope(SignatureDomain::Evidence, rollup_payload, &keys)?;
    let emitted_rollup = emit_patch_compliance_rollup_evidence_from_ledger(
        &ledger,
        &rollup_lookup,
        &meta_rollup,
        &rollup_env,
        &auth,
        &crypto,
    )?;
    assert_eq!(emitted_rollup.policy_decision(), expected_decision);
    assert_eq!(emitted_rollup.policy_decision().warning(), None);
    let (ev3, ocsf3, dec3) = emitted_rollup.into_parts();
    assert_eq!(ev3.record_id(), "ev-pd-rollup");
    assert_eq!(ocsf3.manifest.class_uid, Some(2003));
    assert_eq!(dec3, expected_decision);

    Ok(())
}

#[test]
fn observe_retirement_for_existing_terminal_delivery_detects_zero_and_floor_regression()
-> Result<(), PatchError> {
    let t1 = TenantId::from_bytes([0x77; 16]);
    let digest = Sha256Digest::from_bytes([0x78; 32]);
    let archive = Arc::new(TestRetiredArchive::new());
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?;
    let camp = build_active_campaign_with_params("camp-obs-ret", 3, t1.clone(), digest, &["ep-1"])?;

    // Archive returning Some(0) is always flagged as archive regression even before any floor.
    archive.insert(t1.clone(), "camp-obs-ret", 0);
    assert_eq!(
        ledger.observe_retirement_for_existing_terminal_delivery(&camp),
        SafetyStopRetirementCheck::ArchiveRegressionObserved
    );

    // Record a reclaimed floor of 3 and test exact boundary (< 3 regressed, == 3 verified, > 3 verified).
    ledger
        .reclaimed_watermarks
        .insert((t1.clone(), String::from("camp-obs-ret")), 3);
    archive.insert(t1.clone(), "camp-obs-ret", 2);
    assert_eq!(
        ledger.observe_retirement_for_existing_terminal_delivery(&camp),
        SafetyStopRetirementCheck::ArchiveRegressionObserved
    );
    archive.insert(t1.clone(), "camp-obs-ret", 3);
    assert_eq!(
        ledger.observe_retirement_for_existing_terminal_delivery(&camp),
        SafetyStopRetirementCheck::Verified {
            observed_hwm: Some(3),
        }
    );
    archive.insert(t1, "camp-obs-ret", 4);
    assert_eq!(
        ledger.observe_retirement_for_existing_terminal_delivery(&camp),
        SafetyStopRetirementCheck::Verified {
            observed_hwm: Some(4),
        }
    );
    Ok(())
}

#[test]
fn migrate_durable_floor_anchor_fences_concurrent_writers_for_existing_and_new_tenants()
-> Result<(), PatchError> {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Deterministic hook anchor that simulates concurrent external writers (both on an existing
    // tenant and on a newly introduced tenant, plus a competing migration) arriving mid-migration
    // during both `list_sealed_tenants` and `export_tenant_floors`.
    struct MidMigrationInterferenceAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        existing_tenant: TenantId,
        new_tenant: TenantId,
        armed: AtomicBool,
        attempted_during_list: AtomicBool,
        attempted_during_export: AtomicBool,
        existing_seal_err_on_list: std::sync::Mutex<Option<PatchError>>,
        new_tenant_seal_err_on_list: std::sync::Mutex<Option<PatchError>>,
        existing_seal_err_on_export: std::sync::Mutex<Option<PatchError>>,
        new_tenant_seal_err_on_export: std::sync::Mutex<Option<PatchError>>,
        competing_fence_err: std::sync::Mutex<Option<PatchError>>,
    }

    impl DurableRetiredFloorAnchor for MidMigrationInterferenceAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            let result = self.inner.export_tenant_floors(tenant_id)?;
            if self.armed.load(Ordering::SeqCst)
                && !self.attempted_during_export.swap(true, Ordering::SeqCst)
            {
                let err_existing = self
                    .inner
                    .seal_reclaimed_floors(
                        &self.existing_tenant,
                        &[(String::from("camp-race-ex"), 9)],
                    )
                    .err();
                let err_new = self
                    .inner
                    .seal_reclaimed_floors(&self.new_tenant, &[(String::from("camp-race-new"), 11)])
                    .err();
                if let Ok(mut g) = self.existing_seal_err_on_export.lock() {
                    *g = err_existing;
                }
                if let Ok(mut g) = self.new_tenant_seal_err_on_export.lock() {
                    *g = err_new;
                }
            }
            Ok(result)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            let listed = self.inner.list_sealed_tenants()?;
            if self.armed.load(Ordering::SeqCst)
                && !self.attempted_during_list.swap(true, Ordering::SeqCst)
            {
                let err_existing = self
                    .inner
                    .seal_reclaimed_floors(
                        &self.existing_tenant,
                        &[(String::from("camp-list-ex"), 8)],
                    )
                    .err();
                let err_new = self
                    .inner
                    .seal_reclaimed_floors(&self.new_tenant, &[(String::from("camp-list-new"), 10)])
                    .err();
                let err_fence = self.inner.begin_migration_fence("anchor-competing").err();
                if let Ok(mut g) = self.existing_seal_err_on_list.lock() {
                    *g = err_existing;
                }
                if let Ok(mut g) = self.new_tenant_seal_err_on_list.lock() {
                    *g = err_new;
                }
                if let Ok(mut g) = self.competing_fence_err.lock() {
                    *g = err_fence;
                }
            }
            Ok(listed)
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t_existing = TenantId::from_bytes([0x81; 16]);
    let t_new = TenantId::from_bytes([0x82; 16]);
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t_existing.clone(), "camp-orig", 4);
    archive.insert(t_existing.clone(), "camp-stale", 6);
    archive.insert(t_new.clone(), "camp-new-after", 7);

    let src = Arc::new(MidMigrationInterferenceAnchor {
        inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id("anchor-fenced-src")?,
        existing_tenant: t_existing.clone(),
        new_tenant: t_new.clone(),
        armed: AtomicBool::new(false),
        attempted_during_list: AtomicBool::new(false),
        attempted_during_export: AtomicBool::new(false),
        existing_seal_err_on_list: std::sync::Mutex::new(None),
        new_tenant_seal_err_on_list: std::sync::Mutex::new(None),
        existing_seal_err_on_export: std::sync::Mutex::new(None),
        new_tenant_seal_err_on_export: std::sync::Mutex::new(None),
        competing_fence_err: std::sync::Mutex::new(None),
    });

    let mut primary = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&src) as Arc<dyn DurableRetiredFloorAnchor>)?;
    primary.record_retired_revision_high_water_mark(t_existing.clone(), "camp-orig", 4)?;
    let _ = primary
        .reclaim_archived_retired_markers(&[(t_existing.clone(), String::from("camp-orig"))])?;
    let _ = primary.offload_reclaimed_watermarks_to_durable_anchor(&[(
        t_existing.clone(),
        String::from("camp-orig"),
    )])?;

    // Clone a sibling ledger still pointing at the shared source anchor before cutover.
    let mut stale_sibling = primary.try_clone_for_test()?;

    let dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-fenced-dst",
    )?);
    src.armed.store(true, Ordering::SeqCst);
    primary.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // All mid-migration concurrent seals (both existing tenant and newly introduced tenant) and
    // competing fence acquisition MUST have failed closed during both enumeration and export.
    assert!(src.attempted_during_list.load(Ordering::SeqCst));
    assert!(src.attempted_during_export.load(Ordering::SeqCst));
    assert_eq!(
        src.existing_seal_err_on_list
            .lock()
            .ok()
            .and_then(|g| g.clone()),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor is fenced for migration",
        })
    );
    assert_eq!(
        src.new_tenant_seal_err_on_list
            .lock()
            .ok()
            .and_then(|g| g.clone()),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor is fenced for migration",
        })
    );
    assert_eq!(
        src.existing_seal_err_on_export
            .lock()
            .ok()
            .and_then(|g| g.clone()),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor is fenced for migration",
        })
    );
    assert_eq!(
        src.new_tenant_seal_err_on_export
            .lock()
            .ok()
            .and_then(|g| g.clone()),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor is fenced for migration",
        })
    );
    assert_eq!(
        src.competing_fence_err.lock().ok().and_then(|g| g.clone()),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor is already fenced for migration",
        })
    );

    // Source is permanently fenced as Migrated; neither race write leaked to source or destination.
    assert_eq!(
        src.migration_fence_state()?,
        FloorAnchorMigrationState::Migrated {
            destination_anchor_id: String::from("anchor-fenced-dst"),
            migration_epoch: 1,
        }
    );
    assert_eq!(src.anchored_floor(&t_existing, "camp-list-ex")?, None);
    assert_eq!(src.anchored_floor(&t_existing, "camp-race-ex")?, None);
    assert_eq!(src.anchored_floor(&t_new, "camp-list-new")?, None);
    assert_eq!(src.anchored_floor(&t_new, "camp-race-new")?, None);
    assert_eq!(dst.anchored_floor(&t_existing, "camp-orig")?, Some(4));

    // After cutover, stale sibling ledger holding the old source anchor CANNOT acknowledge any
    // uncovered seal on either the existing tenant or a newly introduced tenant.
    stale_sibling.record_retired_revision_high_water_mark(t_existing.clone(), "camp-stale", 6)?;
    let _ = stale_sibling
        .reclaim_archived_retired_markers(&[(t_existing.clone(), String::from("camp-stale"))])?;
    assert_eq!(
        stale_sibling.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t_existing.clone(),
            String::from("camp-stale"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor seal failed",
        })
    );
    assert_eq!(
        src.seal_reclaimed_floors(&t_new, &[(String::from("camp-new-after"), 7)]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor has been migrated to a successor anchor",
        })
    );
    assert_eq!(
        src.begin_migration_fence("anchor-other"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor has already been migrated",
        })
    );

    // Stale sibling trying to follow migration to a WRONG successor fails closed.
    let wrong_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-wrong-dst",
    )?);
    assert_eq!(
        stale_sibling.migrate_durable_floor_anchor(
            Arc::clone(&wrong_dst) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor was already migrated to a different successor anchor",
        })
    );

    // Stale sibling following migration to the committed successor succeeds via read-only catch-up
    // (without mutating `dst`) and can then offload cleanly onto `dst`.
    let dst_gen_before_catchup = dst
        .anchor_checkpoint(&t_existing)?
        .map_or(0, |cp| cp.generation);
    stale_sibling
        .migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        dst.anchor_checkpoint(&t_existing)?
            .map_or(0, |cp| cp.generation),
        dst_gen_before_catchup
    );
    let _ = stale_sibling.offload_reclaimed_watermarks_to_durable_anchor(&[(
        t_existing.clone(),
        String::from("camp-stale"),
    )])?;
    assert_eq!(dst.anchored_floor(&t_existing, "camp-stale")?, Some(6));

    // Empty-source migration ALSO fences and permanently retires the source anchor so stale
    // holders cannot introduce a new tenant on the old source after empty cutover.
    let empty_src = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-empty-src",
    )?);
    let empty_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-empty-dst",
    )?);
    let mut empty_ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&empty_src) as Arc<dyn DurableRetiredFloorAnchor>)?;
    let mut empty_stale = empty_ledger.try_clone_for_test()?;
    empty_ledger.migrate_durable_floor_anchor(
        Arc::clone(&empty_dst) as Arc<dyn DurableRetiredFloorAnchor>
    )?;
    assert_eq!(
        empty_src.migration_fence_state()?,
        FloorAnchorMigrationState::Migrated {
            destination_anchor_id: String::from("anchor-empty-dst"),
            migration_epoch: 1,
        }
    );
    assert_eq!(
        empty_src.seal_reclaimed_floors(&t_new, &[(String::from("camp-after-empty"), 2)]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor has been migrated to a successor anchor",
        })
    );
    // Stale sibling on empty migrated source can also catch up cleanly to empty_dst.
    empty_stale.migrate_durable_floor_anchor(
        Arc::clone(&empty_dst) as Arc<dyn DurableRetiredFloorAnchor>
    )?;

    Ok(())
}

#[test]
fn floor_anchor_migration_fence_validation_abort_attach_and_fault_boundaries()
-> Result<(), PatchError> {
    let t = TenantId::from_bytes([0x83; 16]);

    // Direct structural validation on FloorAnchorMigrationState & FloorAnchorMigrationFence.
    assert!(FloorAnchorMigrationState::Active.validate().is_ok());
    assert!(
        FloorAnchorMigrationState::Migrating {
            destination_anchor_id: String::from("dst-1"),
            migration_epoch: 1,
        }
        .validate()
        .is_ok()
    );
    assert_eq!(
        FloorAnchorMigrationState::Migrating {
            destination_anchor_id: String::from(" bad"),
            migration_epoch: 1,
        }
        .validate(),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );
    assert_eq!(
        FloorAnchorMigrationState::Migrated {
            destination_anchor_id: String::from("dst-1"),
            migration_epoch: 0,
        }
        .validate(),
        Err(PatchError::InvalidField { field: "epoch" })
    );
    assert_eq!(
        FloorAnchorMigrationFence {
            source_anchor_id: String::from("src-1"),
            destination_anchor_id: String::from("src-1"),
            migration_epoch: 1,
        }
        .validate(),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );
    assert_eq!(
        FloorAnchorMigrationFence {
            source_anchor_id: String::from("src-1"),
            destination_anchor_id: String::from("dst-1"),
            migration_epoch: 0,
        }
        .validate(),
        Err(PatchError::InvalidField { field: "epoch" })
    );

    // Aborting a fence returns anchor to Active, increments epoch, and rejects stale token replay.
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-abort-test",
    )?);
    assert_eq!(
        anchor.begin_migration_fence("anchor-abort-test"),
        Err(PatchError::InvalidField { field: "anchor_id" })
    );
    let fence1 = anchor.begin_migration_fence("anchor-dst-1")?;
    assert_eq!(fence1.migration_epoch, 1);
    // Cannot attach a Migrating anchor via set_durable_floor_anchor.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)
            .err(),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot attach durable retired floor anchor fenced for migration",
        })
    );
    // Mismatched source or destination on commit/abort fails closed.
    let wrong_src_fence = FloorAnchorMigrationFence {
        source_anchor_id: String::from("other-src"),
        destination_anchor_id: String::from("anchor-dst-1"),
        migration_epoch: 1,
    };
    assert_eq!(
        anchor.commit_migration_fence(&wrong_src_fence),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence source mismatch",
        })
    );
    assert_eq!(
        anchor.abort_migration_fence(&wrong_src_fence),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence source mismatch",
        })
    );
    let wrong_dst_fence = FloorAnchorMigrationFence {
        source_anchor_id: String::from("anchor-abort-test"),
        destination_anchor_id: String::from("anchor-dst-other"),
        migration_epoch: 1,
    };
    assert_eq!(
        anchor.commit_migration_fence(&wrong_dst_fence),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence mismatch on commit",
        })
    );
    assert_eq!(
        anchor.abort_migration_fence(&wrong_dst_fence),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence mismatch on abort",
        })
    );

    // Abort fence1 -> Active again, seals work, and replaying fence1 fails closed.
    anchor.abort_migration_fence(&fence1)?;
    assert_eq!(
        anchor.migration_fence_state()?,
        FloorAnchorMigrationState::Active
    );
    let _ = anchor.seal_reclaimed_floors(&t, &[(String::from("camp-after-abort"), 3)])?;
    assert_eq!(
        anchor.commit_migration_fence(&fence1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence mismatch on commit",
        })
    );
    let fence2 = anchor.begin_migration_fence("anchor-dst-2")?;
    assert_eq!(fence2.migration_epoch, 2);
    assert_eq!(
        anchor.commit_migration_fence(&fence1),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration fence mismatch on commit",
        })
    );
    anchor.commit_migration_fence(&fence2)?;
    assert_eq!(
        anchor.migration_fence_state()?,
        FloorAnchorMigrationState::Migrated {
            destination_anchor_id: String::from("anchor-dst-2"),
            migration_epoch: 2,
        }
    );

    // Fresh ledger refuses attaching an already-Migrated anchor; migrating TO a non-Active
    // destination also fails closed.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)
            .err(),
        Some(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot attach migrated durable retired floor anchor without prior checkpoints",
        })
    );
    let fresh_src = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-fresh-src",
    )?);
    let mut fresh_ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&fresh_src) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        fresh_ledger.migrate_durable_floor_anchor(
            Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "destination durable retired floor anchor is not active for migration",
        })
    );
    assert_eq!(
        fresh_src.migration_fence_state()?,
        FloorAnchorMigrationState::Active
    );

    // Faulty source anchor that claims begin_migration_fence succeeded without transitioning
    // migration_fence_state() to Migrating fails closed before enumerating tenants.
    struct LyingFenceAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        lie_on_begin: std::sync::atomic::AtomicBool,
        lie_on_commit: std::sync::atomic::AtomicBool,
        bad_fence_mode: std::sync::atomic::AtomicU8,
    }
    impl DurableRetiredFloorAnchor for LyingFenceAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            self.inner.export_tenant_floors(tenant_id)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            match self
                .bad_fence_mode
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                1 => {
                    return Ok(FloorAnchorMigrationFence {
                        source_anchor_id: self.anchor_id().to_owned(),
                        destination_anchor_id: destination_anchor_id.to_owned(),
                        migration_epoch: 0,
                    });
                }
                2 => {
                    return Ok(FloorAnchorMigrationFence {
                        source_anchor_id: String::from("anchor-wrong-src"),
                        destination_anchor_id: destination_anchor_id.to_owned(),
                        migration_epoch: 1,
                    });
                }
                3 => {
                    return Ok(FloorAnchorMigrationFence {
                        source_anchor_id: self.anchor_id().to_owned(),
                        destination_anchor_id: String::from("anchor-wrong-dst"),
                        migration_epoch: 1,
                    });
                }
                _ => {}
            }
            if self.lie_on_begin.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(FloorAnchorMigrationFence {
                    source_anchor_id: self.anchor_id().to_owned(),
                    destination_anchor_id: destination_anchor_id.to_owned(),
                    migration_epoch: 1,
                });
            }
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            if self.lie_on_commit.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let lying = Arc::new(LyingFenceAnchor {
        inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id("anchor-lying-src")?,
        lie_on_begin: std::sync::atomic::AtomicBool::new(true),
        lie_on_commit: std::sync::atomic::AtomicBool::new(false),
        bad_fence_mode: std::sync::atomic::AtomicU8::new(0),
    });
    let mut lying_ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&lying) as Arc<dyn DurableRetiredFloorAnchor>)?;
    let honest_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-honest-dst",
    )?);
    assert_eq!(
        lying_ledger.migrate_durable_floor_anchor(
            Arc::clone(&honest_dst) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor did not enforce active migration fence",
        })
    );

    // Invalid returned fence (zero epoch, mismatched source_anchor_id, or mismatched
    // destination_anchor_id individually) must each fail closed as invalid migration fence.
    for mode in [1u8, 2, 3] {
        lying
            .bad_fence_mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            lying_ledger.migrate_durable_floor_anchor(
                Arc::clone(&honest_dst) as Arc<dyn DurableRetiredFloorAnchor>
            ),
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor returned invalid migration fence",
            })
        );
    }
    lying
        .bad_fence_mode
        .store(0, std::sync::atomic::Ordering::SeqCst);

    lying
        .lie_on_begin
        .store(false, std::sync::atomic::Ordering::SeqCst);
    lying
        .lie_on_commit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        lying_ledger.migrate_durable_floor_anchor(
            Arc::clone(&honest_dst) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor did not persist migrated fence state",
        })
    );

    Ok(())
}

#[test]
fn migration_fence_error_and_catchup_rejection_paths() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    struct FaultyFenceAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        /// 0 = delegate, 1 = Err on call 1, 2 = invalid state, 3 = Err on call 2,
        /// 4 = Migrating, 5 = Migrated then Err on call 2, 6 = Migrated then Active on call 2,
        /// 7 = Err on call 3 (after commit), 8 = Migrated valid
        state_mode: AtomicU8,
        state_calls: AtomicUsize,
        fail_begin: std::sync::atomic::AtomicBool,
        fail_commit: std::sync::atomic::AtomicBool,
        fail_checkpoint_lookup: std::sync::atomic::AtomicBool,
        empty_export: std::sync::atomic::AtomicBool,
        dst_id: String,
    }

    impl DurableRetiredFloorAnchor for FaultyFenceAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            if self.fail_checkpoint_lookup.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected checkpoint lookup failure",
                });
            }
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            checkpoint: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner
                .verify_checkpoint_continuity(tenant_id, checkpoint)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<(DurableFloorAnchorCheckpoint, BTreeMap<String, u64>)>, PatchError>
        {
            if self.empty_export.load(Ordering::SeqCst) {
                let Some(cp) = self.inner.anchor_checkpoint(tenant_id)? else {
                    return Ok(None);
                };
                let empty_map = BTreeMap::new();
                let digest = compute_floor_anchor_state_digest(tenant_id, &empty_map)?;
                let mut forged = cp;
                forged.floors_state_digest = digest;
                return Ok(Some((forged, empty_map)));
            }
            self.inner.export_tenant_floors(tenant_id)
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            floors: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, floors)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            let call = self.state_calls.fetch_add(1, Ordering::SeqCst) + 1;
            match self.state_mode.load(Ordering::SeqCst) {
                0 => self.inner.migration_fence_state(),
                1 => Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected fence state error",
                }),
                2 => Ok(FloorAnchorMigrationState::Migrating {
                    destination_anchor_id: String::new(),
                    migration_epoch: 0,
                }),
                3 => {
                    if call != 2 {
                        self.inner.migration_fence_state()
                    } else {
                        Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "injected verify fence state error",
                        })
                    }
                }
                4 => Ok(FloorAnchorMigrationState::Migrating {
                    destination_anchor_id: self.dst_id.clone(),
                    migration_epoch: 1,
                }),
                5 => {
                    if call == 1 {
                        Ok(FloorAnchorMigrationState::Migrated {
                            destination_anchor_id: self.dst_id.clone(),
                            migration_epoch: 1,
                        })
                    } else {
                        Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "injected final migrated state error",
                        })
                    }
                }
                6 => {
                    if call == 1 {
                        Ok(FloorAnchorMigrationState::Migrated {
                            destination_anchor_id: self.dst_id.clone(),
                            migration_epoch: 1,
                        })
                    } else {
                        Ok(FloorAnchorMigrationState::Active)
                    }
                }
                7 => {
                    if call >= 4 {
                        Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "injected post-commit state error",
                        })
                    } else {
                        self.inner.migration_fence_state()
                    }
                }
                _ => Ok(FloorAnchorMigrationState::Migrated {
                    destination_anchor_id: self.dst_id.clone(),
                    migration_epoch: 1,
                }),
            }
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            if self.fail_begin.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected begin fence error",
                });
            }
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            if self.fail_commit.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected commit fence error",
                });
            }
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let make_faulty = |id: &str, dst: &str| -> Result<Arc<FaultyFenceAnchor>, PatchError> {
        Ok(Arc::new(FaultyFenceAnchor {
            inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
            state_mode: AtomicU8::new(0),
            state_calls: AtomicUsize::new(0),
            fail_begin: std::sync::atomic::AtomicBool::new(false),
            fail_commit: std::sync::atomic::AtomicBool::new(false),
            fail_checkpoint_lookup: std::sync::atomic::AtomicBool::new(false),
            empty_export: std::sync::atomic::AtomicBool::new(false),
            dst_id: String::from(dst),
        }))
    };

    let dst = make_faulty("anchor-fault-dst", "anchor-other")?;

    // 1. set_durable_floor_anchor rejects lookup failure, invalid state, Migrating, and Migrated without checkpoints.
    let src_attach = make_faulty("anchor-fault-attach", "anchor-fault-dst")?;
    src_attach.state_mode.store(1, Ordering::SeqCst);
    assert_eq!(
        EndpointExecutionLedger::new()
            .set_durable_floor_anchor(Arc::clone(&src_attach) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration state lookup failed",
        })
    );
    src_attach.state_mode.store(2, Ordering::SeqCst);
    assert_eq!(
        EndpointExecutionLedger::new()
            .set_durable_floor_anchor(Arc::clone(&src_attach) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid migration state",
        })
    );
    src_attach.state_mode.store(4, Ordering::SeqCst);
    assert_eq!(
        EndpointExecutionLedger::new()
            .set_durable_floor_anchor(Arc::clone(&src_attach) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot attach durable retired floor anchor fenced for migration",
        })
    );
    src_attach.state_mode.store(8, Ordering::SeqCst);
    assert_eq!(
        EndpointExecutionLedger::new()
            .set_durable_floor_anchor(Arc::clone(&src_attach) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot attach migrated durable retired floor anchor without prior checkpoints",
        })
    );

    // 2. Destination state lookup failure.
    let src = make_faulty("anchor-fault-src", "anchor-fault-dst")?;
    let mut ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&src) as Arc<dyn DurableRetiredFloorAnchor>)?;
    dst.state_mode.store(1, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "destination durable retired floor anchor migration state lookup failed",
        })
    );
    dst.state_mode.store(0, Ordering::SeqCst);

    // 3. Source state lookup failure, invalid state, already Migrating, begin failure, verify failure.
    src.state_mode.store(1, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration state lookup failed",
        })
    );
    src.state_mode.store(2, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor reported invalid migration state",
        })
    );
    src.state_mode.store(4, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor is already fenced for migration",
        })
    );
    src.state_mode.store(0, Ordering::SeqCst);
    src.fail_begin.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor failed to acquire migration fence",
        })
    );
    src.fail_begin.store(false, Ordering::SeqCst);

    // Verify-still-fenced lookup failure (call 2 fails; guard aborts fence on drop).
    src.state_calls.store(0, Ordering::SeqCst);
    src.state_mode.store(3, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration state lookup failed",
        })
    );
    src.state_mode.store(0, Ordering::SeqCst);

    // 4. Commit failure and post-commit state lookup failure (empty tenant migration hits commit).
    src.fail_commit.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor failed to commit migration fence",
        })
    );
    // Commit failure where abort_migration_fence succeeds but post-abort state verification fails
    // MUST still report abort cleanup failure (both conditions must hold).
    src.state_calls.store(0, Ordering::SeqCst);
    src.state_mode.store(7, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor failed to commit migration fence and abort cleanup failed",
        })
    );
    src.state_mode.store(0, Ordering::SeqCst);
    src.fail_commit.store(false, Ordering::SeqCst);

    let src_post = make_faulty("anchor-fault-post", "anchor-fault-dst")?;
    let mut ledger_post = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&src_post) as Arc<dyn DurableRetiredFloorAnchor>)?;
    src_post.state_calls.store(0, Ordering::SeqCst);
    src_post.state_mode.store(7, Ordering::SeqCst);
    assert_eq!(
        ledger_post
            .migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration state lookup failed after commit",
        })
    );

    // 5. Externally-sealed tenant checkpoint lookup failure.
    let tenant = tenant();
    src.inner
        .seal_reclaimed_floors(&tenant, &[(String::from("camp-fault-1"), 7)])?;
    src.fail_checkpoint_lookup.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor checkpoint lookup failed",
        })
    );
    src.fail_checkpoint_lookup.store(false, Ordering::SeqCst);

    // 6. Catch-up (already_migrated) failure modes: missing dst checkpoint, lower dst floor,
    // final source state lookup failure, and source exiting Migrated state mid-catchup.
    src.state_mode.store(8, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "destination durable retired floor anchor produced no checkpoint during migration",
        })
    );
    dst.inner
        .seal_reclaimed_floors(&tenant, &[(String::from("camp-fault-1"), 3)])?;
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "destination durable retired floor anchor missing migrated continuity floor",
        })
    );
    dst.inner
        .seal_reclaimed_floors(&tenant, &[(String::from("camp-fault-1"), 7)])?;
    src.state_calls.store(0, Ordering::SeqCst);
    src.state_mode.store(5, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration state lookup failed",
        })
    );
    src.state_calls.store(0, Ordering::SeqCst);
    src.state_mode.store(6, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor exited migrated state during catch-up",
        })
    );

    Ok(())
}

#[test]
fn verified_floor_baselines_reject_malicious_anchor_dropping_or_lowering_floors_across_generations()
-> Result<(), PatchError> {
    use std::sync::RwLock;

    type TamperableAnchorState = (
        BTreeMap<TenantId, BTreeMap<String, u64>>,
        BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        BTreeMap<TenantId, Vec<DurableFloorAnchorCheckpoint>>,
        FloorAnchorMigrationState,
    );

    struct TamperableAnchor {
        anchor_id: String,
        state: RwLock<TamperableAnchorState>,
    }

    impl TamperableAnchor {
        fn new(anchor_id: &str) -> Self {
            Self {
                anchor_id: anchor_id.to_owned(),
                state: RwLock::new((
                    BTreeMap::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    FloorAnchorMigrationState::Active,
                )),
            }
        }

        fn advance_to_exact_floors(
            &self,
            tenant_id: &TenantId,
            next_floors: BTreeMap<String, u64>,
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            let mut guard =
                self.state
                    .write()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            let prev_cp = guard.1.get(tenant_id).cloned();
            let next_gen = prev_cp.as_ref().map_or(1, |cp| cp.generation + 1);
            let floors_state_digest = compute_floor_anchor_state_digest(tenant_id, &next_floors)?;
            let history_digest = compute_floor_anchor_history_digest(
                &self.anchor_id,
                tenant_id,
                next_gen,
                prev_cp.as_ref().map(|cp| &cp.history_digest),
                &floors_state_digest,
            )?;
            let next_cp = DurableFloorAnchorCheckpoint {
                anchor_id: self.anchor_id.clone(),
                generation: next_gen,
                history_digest,
                floors_state_digest,
            };
            guard.0.insert(tenant_id.clone(), next_floors);
            guard.1.insert(tenant_id.clone(), next_cp.clone());
            guard
                .2
                .entry(tenant_id.clone())
                .or_default()
                .push(next_cp.clone());
            Ok(next_cp)
        }
    }

    impl DurableRetiredFloorAnchor for TamperableAnchor {
        fn anchor_id(&self) -> &str {
            &self.anchor_id
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            Ok(guard.1.get(tenant_id).cloned())
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            Ok(guard
                .2
                .get(tenant_id)
                .is_some_and(|hist| hist.iter().any(|cp| cp == expected)))
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            Ok(guard
                .0
                .get(tenant_id)
                .and_then(|m| m.get(campaign_id).copied()))
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            let Some(cp) = guard.1.get(tenant_id).cloned() else {
                return Ok(None);
            };
            let floors = guard.0.get(tenant_id).cloned().unwrap_or_default();
            Ok(Some((cp, floors)))
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            Ok(guard.1.keys().cloned().collect())
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            let mut merged = {
                let guard =
                    self.state
                        .read()
                        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                            reason: "tamperable anchor lock poisoned",
                        })?;
                guard.0.get(tenant_id).cloned().unwrap_or_default()
            };
            for (cid, floor) in entries {
                merged
                    .entry(cid.clone())
                    .and_modify(|v| *v = (*v).max(*floor))
                    .or_insert(*floor);
            }
            self.advance_to_exact_floors(tenant_id, merged)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            let guard =
                self.state
                    .read()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            Ok(guard.3.clone())
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            let mut guard =
                self.state
                    .write()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            guard.3 = FloorAnchorMigrationState::Migrating {
                destination_anchor_id: destination_anchor_id.to_owned(),
                migration_epoch: 1,
            };
            Ok(FloorAnchorMigrationFence {
                source_anchor_id: self.anchor_id.clone(),
                destination_anchor_id: destination_anchor_id.to_owned(),
                migration_epoch: 1,
            })
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            let mut guard =
                self.state
                    .write()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            guard.3 = FloorAnchorMigrationState::Migrated {
                destination_anchor_id: fence.destination_anchor_id.clone(),
                migration_epoch: fence.migration_epoch,
            };
            Ok(())
        }
        fn abort_migration_fence(
            &self,
            _fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            let mut guard =
                self.state
                    .write()
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "tamperable anchor lock poisoned",
                    })?;
            guard.3 = FloorAnchorMigrationState::Active;
            Ok(())
        }
    }

    let t = tenant();
    let archive = Arc::new(TestRetiredArchive::new());
    archive.insert(t.clone(), "camp-a", 5);
    archive.insert(t.clone(), "camp-b", 2);

    let anchor = Arc::new(TamperableAnchor::new("anchor-tamper"));
    anchor.advance_to_exact_floors(
        &t,
        BTreeMap::from([(String::from("camp-a"), 5), (String::from("camp-b"), 2)]),
    )?;

    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // Observe generation 1 and populate verified baseline for camp-a=5, camp-b=2.
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-a")?,
        Some(5)
    );

    // Legitimate monotonic advancement to generation 2 (camp-a: 5 -> 7, camp-b: 2) succeeds.
    archive.insert(t.clone(), "camp-a", 7);
    anchor.advance_to_exact_floors(
        &t,
        BTreeMap::from([(String::from("camp-a"), 7), (String::from("camp-b"), 2)]),
    )?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-a")?,
        Some(7)
    );

    // Malicious generation 3 lowers camp-a (7 -> 3) with a cryptographically valid chain.
    anchor.advance_to_exact_floors(
        &t,
        BTreeMap::from([(String::from("camp-a"), 3), (String::from("camp-b"), 2)]),
    )?;
    let expected_baseline_err = PatchError::RetiredCampaignArchiveFailed {
        reason: "durable retired floor anchor dropped or regressed a previously verified continuity floor across generations",
    };
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-a"),
        Err(expected_baseline_err.clone())
    );
    // Clearing transient floor cache entries must NOT erase persistent verified baselines.
    ledger.verified_anchor_floor_cache.clear_floor_entries()?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-a"),
        Err(expected_baseline_err.clone())
    );
    // Re-attaching or migrating from this regressed anchor also fails closed.
    assert_eq!(
        ledger.set_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(expected_baseline_err.clone())
    );
    let dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-dst-baseline",
    )?);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(expected_baseline_err.clone())
    );

    // Malicious generation 4 drops camp-b completely while restoring camp-a=7.
    anchor.advance_to_exact_floors(&t, BTreeMap::from([(String::from("camp-a"), 7)]))?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-a"),
        Err(expected_baseline_err)
    );

    Ok(())
}

#[test]
fn admitted_campaign_enforces_per_endpoint_attempt_cap_and_reserved_slot_ceiling()
-> Result<(), PatchError> {
    let mk_camp = |id: &str, eps: &[&str]| -> Result<CampaignRevision, PatchError> {
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from(id),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery(None)?,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy(),
                    default_window_revision_id: String::from("w1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts: vec![cohort_with_digest(eps)?],
            }],
            strict_stop: true,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok(camp)
    };

    // 1. Per-endpoint attempt cap prevents one endpoint from consuming a sibling's reserved slot.
    let mut ledger = EndpointExecutionLedger::with_capacity_limits(20, 10)?;
    let mut camp1 = mk_camp("camp-attempt-cap", &["ep-1", "ep-2"])?;
    ledger.admit_campaign(&camp1, 1)?;
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-1",
        "k1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-1",
        "k1",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp1,
            "ep-1",
            "k2",
            1,
            EndpointExecutionState::Queued
        ),
        Err(PatchError::EndpointAttemptLimitExceeded {
            endpoint_id: String::from("ep-1"),
            max_attempts: 1,
        })
    );
    // Sibling ep-2 still succeeds on its reserved attempt slot.
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-2",
        "k3",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-2",
        "k3",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-2",
        "k3",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp1,
        "ep-2",
        "k3",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;

    // Reclaiming the retired revision removes its admitted_max_attempts_per_endpoint entry.
    let key1 = CampaignIdentityKey {
        tenant_id: tenant(),
        campaign_id: String::from("camp-attempt-cap"),
        campaign_revision: 1,
        content_digest: default_content_digest(),
    };
    assert!(
        ledger
            .admitted_max_attempts_per_endpoint
            .contains_key(&key1)
    );
    camp1.halt_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;
    assert_eq!(ledger.prune_retired_campaign(&camp1)?, 2);
    assert!(
        !ledger
            .admitted_max_attempts_per_endpoint
            .contains_key(&key1)
    );

    // 2. Reserved-slot ceiling blocks new entries once pre-admission deliveries already filled
    // the admitted reservation budget, even when an endpoint has not yet exhausted its own cap.
    let camp2 = mk_camp("camp-reserved-ceiling", &["ep-1", "ep-2"])?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "pre-1",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "pre-1",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "pre-2",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp2,
        "ep-1",
        "pre-2",
        1,
        EndpointExecutionState::FailedTerminal,
    )?;
    // Admitting with max_attempts = 1 reserves 2 * 1 = 2 total slots, which are already filled.
    ledger.admit_campaign(&camp2, 1)?;
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp2,
            "ep-2",
            "post-1",
            1,
            EndpointExecutionState::Queued
        ),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 2 })
    );

    Ok(())
}

#[test]
fn migration_fence_abort_error_propagation_and_interrupted_recovery_paths() -> Result<(), PatchError>
{
    use std::sync::atomic::{AtomicBool, Ordering};

    struct RecoverableFaultyAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        fail_export: AtomicBool,
        fail_abort: AtomicBool,
        lie_abort_stays_migrating: AtomicBool,
        fail_state_after_abort: AtomicBool,
    }

    impl RecoverableFaultyAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                fail_export: AtomicBool::new(false),
                fail_abort: AtomicBool::new(false),
                lie_abort_stays_migrating: AtomicBool::new(false),
                fail_state_after_abort: AtomicBool::new(false),
            })
        }
    }

    impl DurableRetiredFloorAnchor for RecoverableFaultyAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }
        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }
        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            expected: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, expected)
        }
        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            self.inner.anchored_floor(tenant_id, campaign_id)
        }
        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            if self.fail_export.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected export failure",
                });
            }
            self.inner.export_tenant_floors(tenant_id)
        }
        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }
        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }
        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            if self.fail_state_after_abort.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected post-abort state lookup failure",
                });
            }
            self.inner.migration_fence_state()
        }
        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }
        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }
        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            if self.fail_abort.load(Ordering::SeqCst) {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "injected abort failure",
                });
            }
            if self.lie_abort_stays_migrating.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.inner.abort_migration_fence(fence)
        }
    }

    let t = tenant();
    let src = Arc::new(RecoverableFaultyAnchor::new("anchor-rec-src")?);
    src.inner
        .seal_reclaimed_floors(&t, &[(String::from("camp-rec"), 4)])?;
    let dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-rec-dst",
    )?);
    let other_dst = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-rec-other",
    )?);

    // Without an attached anchor, both recovery methods fail closed.
    let mut empty_ledger = EndpointExecutionLedger::new();
    assert_eq!(
        empty_ledger.abort_interrupted_floor_anchor_migration(),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "no durable retired floor anchor configured",
        })
    );
    assert_eq!(
        empty_ledger.resume_durable_floor_anchor_migration(
            Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>,
            0,
        ),
        Err(PatchError::InvalidField {
            field: "migration_epoch",
        })
    );
    assert_eq!(
        empty_ledger.resume_durable_floor_anchor_migration(
            Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>,
            1,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "current durable retired floor anchor required before resuming migration",
        })
    );

    let mut ledger = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&src) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // On an Active anchor: abort returns Ok(false); resume fails closed.
    assert!(!ledger.abort_interrupted_floor_anchor_migration()?);
    assert_eq!(
        ledger.resume_durable_floor_anchor_migration(
            Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>,
            1,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor is not fenced for migration recovery",
        })
    );

    // 1. Transfer fails AND abort fails -> explicit compound error surfaces instead of silent drop.
    src.fail_export.store(true, Ordering::SeqCst);
    src.fail_abort.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration failed and aborting source migration fence also failed",
        })
    );
    // Source remains fenced in Migrating (epoch 1 -> anchor-rec-dst).
    assert_eq!(
        src.migration_fence_state()?,
        FloorAnchorMigrationState::Migrating {
            destination_anchor_id: String::from("anchor-rec-dst"),
            migration_epoch: 1,
        }
    );

    // 2. Explicit abort_interrupted_floor_anchor_migration reports abort errors and lying-abort.
    assert_eq!(
        ledger.abort_interrupted_floor_anchor_migration(),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor failed to abort migration fence",
        })
    );
    src.fail_abort.store(false, Ordering::SeqCst);
    src.lie_abort_stays_migrating.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.abort_interrupted_floor_anchor_migration(),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor did not return to active state after migration abort",
        })
    );
    src.lie_abort_stays_migrating.store(false, Ordering::SeqCst);
    // Clean abort returns Ok(true) and restores Active state.
    assert!(ledger.abort_interrupted_floor_anchor_migration()?);
    assert_eq!(
        src.migration_fence_state()?,
        FloorAnchorMigrationState::Active
    );

    // 3. Leave source wedged in Migrating (epoch 2) and recover via resume_durable_floor_anchor_migration.
    src.fail_abort.store(true, Ordering::SeqCst);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor migration failed and aborting source migration fence also failed",
        })
    );
    src.fail_export.store(false, Ordering::SeqCst);
    src.fail_abort.store(false, Ordering::SeqCst);

    // Mismatched destination or epoch fails closed before touching destination.
    assert_eq!(
        ledger.resume_durable_floor_anchor_migration(
            Arc::clone(&other_dst) as Arc<dyn DurableRetiredFloorAnchor>,
            2,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration fence does not match requested recovery destination or epoch",
        })
    );
    assert_eq!(
        ledger.resume_durable_floor_anchor_migration(
            Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>,
            99,
        ),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "source durable retired floor anchor migration fence does not match requested recovery destination or epoch",
        })
    );

    // Exact matching destination + epoch completes migration cleanly.
    ledger.resume_durable_floor_anchor_migration(
        Arc::clone(&dst) as Arc<dyn DurableRetiredFloorAnchor>,
        2,
    )?;
    assert_eq!(
        src.migration_fence_state()?,
        FloorAnchorMigrationState::Migrated {
            destination_anchor_id: String::from("anchor-rec-dst"),
            migration_epoch: 2,
        }
    );
    assert_eq!(dst.anchored_floor(&t, "camp-rec")?, Some(4));

    // Aborting an already-Migrated anchor fails closed.
    let mut migrated_holder = EndpointExecutionLedger::new();
    migrated_holder.durable_floor_anchor =
        Some(Arc::clone(&src) as Arc<dyn DurableRetiredFloorAnchor>);
    assert_eq!(
        migrated_holder.abort_interrupted_floor_anchor_migration(),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "cannot abort already-committed durable retired floor anchor migration",
        })
    );

    Ok(())
}

#[test]
fn ledger_tracked_lease_expiry_prevents_understated_pause_confirmation_and_reclaims_cleanly()
-> Result<(), PatchError> {
    let mk_camp = |t_id: TenantId,
                   id: &str,
                   rev: u64,
                   eps: &[&str]|
     -> Result<CampaignRevision, PatchError> {
        let mut camp = CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from(id),
            revision: rev,
            tenant_id: t_id.clone(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: valid_recovery_for_tenant_and_digest(
                t_id,
                None,
                default_content_digest(),
            )?,
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy(),
                    default_window_revision_id: String::from("w1"),
                    default_window_registry_digest: Sha256Digest::from_bytes([0xbb; 32]),
                },
                wave_cohorts: vec![cohort_with_digest(eps)?],
            }],
            strict_stop: true,
            now_secs: 1_000,
        })?;
        camp.activate()?;
        Ok(camp)
    };

    let t1 = tenant();
    let t2 = TenantId::from_bytes([0x99; 16]);
    let mut ledger = EndpointExecutionLedger::with_capacity_limits(3, 2)?;
    let mut camp = mk_camp(t1.clone(), "camp-lease-track", 1, &["ep-1", "ep-2", "ep-3"])?;
    let agent = principal("agent:ep-1")?;

    // Validation guards: invalid endpoint ID, epoch 0, stale epoch, non-cohort endpoint.
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, " ", 1, 5_000),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 0, 5_000),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 1,
            presented_epoch: 0,
        })
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 2, 5_000),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: 1,
            presented_epoch: 2,
        })
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-outside", 1, 5_000),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-outside"),
        })
    );

    // Monotonic lease tracking: 5_000 -> 6_000 -> 4_000 stays at 6_000.
    assert_eq!(ledger.max_issued_lease_expiry_secs(&camp, "ep-1"), None);
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 1, 5_000)?,
        5_000
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 1, 6_000)?,
        6_000
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 1, 4_000)?,
        6_000
    );
    assert_eq!(
        ledger.max_issued_lease_expiry_secs(&camp, "ep-1"),
        Some(6_000)
    );

    // Per-tenant quota = 2 (ep-1 and ep-2 fill t1; ep-3 hits per-tenant quota).
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-2", 1, 5_500)?,
        5_500
    );
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-3", 1, 5_500),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    // Renewing an already-tracked endpoint succeeds even at per-tenant quota.
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-2", 1, 5_800)?,
        5_800
    );

    // Global quota = 3 (t2 takes slot 3; a 2nd t2 endpoint hits global cap).
    let camp_t2 = mk_camp(t2, "camp-lease-t2", 1, &["ep-a", "ep-b"])?;
    assert_eq!(
        camp_t2.issue_or_renew_lease_in_ledger(&mut ledger, "ep-a", 1, 5_000)?,
        5_000
    );
    assert_eq!(
        camp_t2.issue_or_renew_lease_in_ledger(&mut ledger, "ep-b", 1, 5_000),
        Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries: 3 })
    );

    // Durably completed endpoint cannot obtain a new lease.
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "k-done",
        1,
        EndpointExecutionState::Queued,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "k-done",
        1,
        EndpointExecutionState::Dispatched,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "k-done",
        1,
        EndpointExecutionState::Applying,
    )?;
    test_record_delivery(
        &mut ledger,
        &camp,
        "ep-2",
        "k-done",
        1,
        EndpointExecutionState::VerifiedSucceeded,
    )?;
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-2", 1, 7_000),
        Err(PatchError::EndpointExecutionAlreadyCompleted {
            endpoint_id: String::from("ep-2"),
        })
    );

    // Pause campaign and verify effective_pause_status_in_ledger enforces
    // max(tracked_lease_expiry=6_000, caller_supplied).
    let stale_running_clone = camp.clone();
    camp.pause_in_ledger(&mut ledger, 2_000, String::from(NONCE_A))?;
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", camp.epoch(), 7_000),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively paused in execution ledger",
        })
    );
    // Stale running clone has an older epoch than the paused ledger authority.
    assert_eq!(
        stale_running_clone.issue_or_renew_lease_in_ledger(
            &mut ledger,
            "ep-1",
            camp.epoch(),
            7_000,
        ),
        Err(PatchError::StaleCampaignEpoch {
            current_epoch: camp.epoch(),
            presented_epoch: stale_running_clone.epoch(),
        })
    );
    // Fresh ledger with no prior authority still rejects a locally paused campaign as paused.
    let mut fresh_state_ledger = EndpointExecutionLedger::new();
    assert_eq!(
        camp.issue_or_renew_lease_in_ledger(&mut fresh_state_ledger, "ep-1", camp.epoch(), 7_000),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively paused in execution ledger",
        })
    );

    // Understated caller lease_expires_at_secs = 2_000 cannot confirm pause before 6_000 + 60.
    assert_eq!(
        camp.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-1",
                expected_endpoint_signer: &agent,
                receipt: None,
                lease_expires_at_secs: 2_000,
                clock_uncertainty_secs: 60,
                now_secs: 6_059,
            },
        )?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );
    assert_eq!(
        camp.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-1",
                expected_endpoint_signer: &agent,
                receipt: None,
                lease_expires_at_secs: 2_000,
                clock_uncertainty_secs: 60,
                now_secs: 6_060,
            },
        )?,
        EffectivePauseStatus::ConfirmedByLeaseExpiry
    );
    // Larger caller lease_expires_at_secs = 7_000 also takes max and stays Pending at 6_500.
    assert_eq!(
        camp.effective_pause_status_in_ledger(
            &ledger,
            &PauseConfirmationInput {
                endpoint_id: "ep-1",
                expected_endpoint_signer: &agent,
                receipt: None,
                lease_expires_at_secs: 7_000,
                clock_uncertainty_secs: 60,
                now_secs: 6_500,
            },
        )?,
        EffectivePauseStatus::PendingDisconnectConfirmation
    );

    // Halt + reclaim clears retired revision's lease entries and frees per-tenant lease quota.
    camp.halt_in_ledger(&mut ledger, 7_000, String::from(NONCE_B))?;
    // Stale running clone still sees authoritative halt in ledger.
    assert_eq!(
        stale_running_clone.issue_or_renew_lease_in_ledger(
            &mut ledger,
            "ep-1",
            camp.epoch(),
            8_000,
        ),
        Err(PatchError::InvalidCampaignState {
            reason: "campaign revision is authoritatively halted in execution ledger",
        })
    );
    assert_eq!(ledger.prune_retired_campaign(&camp)?, 1);
    assert_eq!(ledger.max_issued_lease_expiry_secs(&camp, "ep-1"), None);
    assert_eq!(ledger.max_issued_lease_expiry_secs(&camp, "ep-2"), None);
    // Tenant 2's lease entry must survive pruning of tenant 1's campaign.
    assert_eq!(
        ledger.max_issued_lease_expiry_secs(&camp_t2, "ep-a"),
        Some(5_000)
    );
    let camp_rev2 = mk_camp(t1.clone(), "camp-lease-track", 2, &["ep-1", "ep-2"])?;
    assert_eq!(
        camp_rev2.issue_or_renew_lease_in_ledger(&mut ledger, "ep-1", 1, 9_000)?,
        9_000
    );

    // Endpoint ID length boundary (exact MAX_EXECUTION_ENDPOINT_ID_BYTES succeeds; +1 fails)
    // and scoped lease reclamation (same-tenant sibling campaign & higher revision survive,
    // keeping non-zero lease_tenant_counts intact).
    let max_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES);
    let over_ep = "e".repeat(MAX_EXECUTION_ENDPOINT_ID_BYTES + 1);
    let mut scoped_ledger = EndpointExecutionLedger::with_capacity_limits(8, 3)?;
    let mut c_target_r1 = mk_camp(t1.clone(), "camp-scope-a", 1, &[max_ep.as_str()])?;
    let c_target_r2 = mk_camp(t1.clone(), "camp-scope-a", 2, &["ep-r2"])?;
    let c_sibling = mk_camp(t1, "camp-scope-b", 1, &["ep-sib", "ep-sib-2", "ep-sib-3"])?;
    assert_eq!(
        c_target_r1.issue_or_renew_lease_in_ledger(&mut scoped_ledger, &over_ep, 1, 5_000),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );
    assert_eq!(
        c_target_r1.issue_or_renew_lease_in_ledger(&mut scoped_ledger, &max_ep, 1, 5_000)?,
        5_000
    );
    assert_eq!(
        c_target_r2.issue_or_renew_lease_in_ledger(&mut scoped_ledger, "ep-r2", 1, 6_000)?,
        6_000
    );
    assert_eq!(
        c_sibling.issue_or_renew_lease_in_ledger(&mut scoped_ledger, "ep-sib", 1, 7_000)?,
        7_000
    );
    // Pruning camp-scope-a rev 1 removes ONLY rev 1's lease, preserving rev 2, sibling camp-scope-b,
    // and tenant t1's remaining count (= 2 of 3).
    c_target_r1.halt_in_ledger(&mut scoped_ledger, 8_000, String::from(NONCE_C))?;
    assert_eq!(scoped_ledger.prune_retired_campaign(&c_target_r1)?, 0);
    assert_eq!(
        scoped_ledger.max_issued_lease_expiry_secs(&c_target_r1, &max_ep),
        None
    );
    assert_eq!(
        scoped_ledger.max_issued_lease_expiry_secs(&c_target_r2, "ep-r2"),
        Some(6_000)
    );
    assert_eq!(
        scoped_ledger.max_issued_lease_expiry_secs(&c_sibling, "ep-sib"),
        Some(7_000)
    );
    // With 2 active leases remaining for t1 (cap 3), one more succeeds and a 4th hits quota.
    assert_eq!(
        c_sibling.issue_or_renew_lease_in_ledger(&mut scoped_ledger, "ep-sib-2", 1, 7_100)?,
        7_100
    );
    assert_eq!(
        c_sibling.issue_or_renew_lease_in_ledger(&mut scoped_ledger, "ep-sib-3", 1, 7_200),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 3,
        })
    );

    Ok(())
}

#[test]
fn poisoned_verified_anchor_floor_cache_locks_fail_closed_across_all_methods()
-> Result<(), PatchError> {
    let t = tenant();
    let expected_err = PatchError::RetiredCampaignArchiveFailed {
        reason: "verified anchor floor cache lock poisoned",
    };
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-poison-test",
    )?);
    let cp = anchor.seal_reclaimed_floors(&t, &[(String::from("camp-p"), 3)])?;

    // Helper to poison one of the three internal mutexes using std::panic::resume_unwind.
    let poison_observed = |ledger: &EndpointExecutionLedger| {
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                if let Ok(_guard) = ledger
                    .verified_anchor_floor_cache
                    .observed_checkpoints_for_test()
                    .lock()
                {
                    std::panic::resume_unwind(Box::new(()));
                }
            })
            .join()
        });
    };
    let poison_baselines = |ledger: &EndpointExecutionLedger| {
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                if let Ok(_guard) = ledger
                    .verified_anchor_floor_cache
                    .verified_floor_baselines_for_test()
                    .lock()
                {
                    std::panic::resume_unwind(Box::new(()));
                }
            })
            .join()
        });
    };
    let poison_entries = |ledger: &EndpointExecutionLedger| {
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                if let Ok(_guard) = ledger.verified_anchor_floor_cache.entries_for_test().lock() {
                    std::panic::resume_unwind(Box::new(()));
                }
            })
            .join()
        });
    };

    // 1. Poisoned observed_checkpoints mutex fails closed on all readers, writers, and test snapshot.
    let ledger1 = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    poison_observed(&ledger1);
    assert_eq!(
        ledger1.verified_anchor_floor_cache.observed_checkpoint(&t),
        Err(expected_err.clone())
    );
    assert_eq!(
        ledger1
            .verified_anchor_floor_cache
            .all_observed_checkpoints(),
        Err(expected_err.clone())
    );
    assert_eq!(
        ledger1.verified_anchor_floor_cache.observed_len(),
        Err(expected_err.clone())
    );
    assert_eq!(
        ledger1.tracked_anchored_tenant_count(),
        Err(expected_err.clone())
    );
    assert_eq!(ledger1.export_retired_markers(), Err(expected_err.clone()));
    assert_eq!(
        ledger1.try_clone_for_test().err(),
        Some(expected_err.clone())
    );
    assert_eq!(
        ledger1.verified_anchor_floor_cache.clear_all(),
        Err(expected_err.clone())
    );

    // 2. Poisoned verified_floor_baselines mutex fails closed on baseline verification and snapshot.
    let ledger2 = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    poison_baselines(&ledger2);
    assert_eq!(
        ledger2
            .verified_anchor_floor_cache
            .verify_floor_baselines(&t, &BTreeMap::new()),
        Err(expected_err.clone())
    );
    assert_eq!(
        ledger2.try_clone_for_test().err(),
        Some(expected_err.clone())
    );
    assert_eq!(
        ledger2.verified_anchor_floor_cache.clear_all(),
        Err(expected_err.clone())
    );

    // 3. Poisoned entries mutex fails closed on lookup, clear_floor_entries, and snapshot.
    let ledger3 = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    poison_entries(&ledger3);
    assert_eq!(
        ledger3
            .verified_anchor_floor_cache
            .lookup_verified_floor(&t, &cp, "camp-p"),
        Err(expected_err.clone())
    );
    assert_eq!(
        ledger3.verified_anchor_floor_cache.clear_floor_entries(),
        Err(expected_err.clone())
    );
    assert_eq!(ledger3.try_clone_for_test().err(), Some(expected_err));

    Ok(())
}

#[test]
fn window_registry_and_endpoint_id_enforce_kernel_canonical_scope_and_249_byte_bound()
-> Result<(), PatchError> {
    assert_eq!(MAX_EXECUTION_ENDPOINT_ID_BYTES, 249);
    let ep_249 = "e".repeat(249);
    let ep_250 = "e".repeat(250);
    let dev_scope_256 = format!("device:{ep_249}");
    assert_eq!(dev_scope_256.len(), 256);

    assert!(is_valid_campaign_endpoint_id("ep-1"));
    assert!(is_valid_campaign_endpoint_id(&ep_249));
    assert!(!is_valid_campaign_endpoint_id(""));
    assert!(!is_valid_campaign_endpoint_id("   "));
    assert!(!is_valid_campaign_endpoint_id("HOST-01"));
    assert!(!is_valid_campaign_endpoint_id("ep bad"));
    assert!(!is_valid_campaign_endpoint_id(&ep_250));

    assert!(is_valid_window_target_scope("*"));
    assert!(is_valid_window_target_scope(&dev_scope_256));
    assert!(!is_valid_window_target_scope(""));
    assert!(!is_valid_window_target_scope("  "));
    assert!(!is_valid_window_target_scope("device:HOST-01"));
    assert!(!is_valid_window_target_scope(&format!("device:{ep_250}")));

    // Cohort validation rejects uppercase and >249-byte IDs, and accepts exact 249-byte IDs.
    assert_eq!(
        compute_cohort_digest(&BTreeSet::from([String::from("HOST-01")])),
        Err(PatchError::InvalidField {
            field: "pinned_cohort",
        })
    );
    assert_eq!(
        compute_cohort_digest(&BTreeSet::from([ep_250.clone()])),
        Err(PatchError::InvalidField {
            field: "pinned_cohort",
        })
    );
    let cohort_249 = BTreeSet::from([ep_249.clone()]);
    let cohort_249_digest = compute_cohort_digest(&cohort_249)?;

    // Registry validation rejects uppercase window scopes, uppercase membership keys/scopes,
    // and 250-byte membership keys, while accepting wildcard `*` and 256-byte `device:{ep_249}`.
    let valid_device_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: dev_scope_256.clone(),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x41; 32]),
        interval: WindowInterval {
            start_utc: 1_000,
            end_utc: 2_000,
        },
    };
    let wildcard_window = ScopedWindow {
        scope: WindowScopeKey {
            tenant_id: tenant(),
            target_scope: String::from("*"),
        },
        gate_policy_digest: Sha256Digest::from_bytes([0x41; 32]),
        interval: WindowInterval {
            start_utc: 1_000,
            end_utc: 2_000,
        },
    };
    let registry_ok = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-canonical-249"),
        windows: vec![valid_device_window.clone(), wildcard_window],
        endpoint_scope_memberships: BTreeMap::from([(
            ep_249.clone(),
            BTreeSet::from([String::from("*"), String::from("site:ward-a")]),
        )]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let registry_digest = compute_window_registry_digest(&registry_ok)?;

    let mut bad_upper_win = registry_ok.clone();
    bad_upper_win.windows[0].scope.target_scope = String::from("device:HOST-01");
    assert_eq!(
        compute_window_registry_digest(&bad_upper_win),
        Err(PatchError::WindowScopeMismatch)
    );

    let mut bad_upper_member_key = registry_ok.clone();
    bad_upper_member_key.endpoint_scope_memberships.insert(
        String::from("HOST-01"),
        BTreeSet::from([String::from("site:ward-a")]),
    );
    assert_eq!(
        compute_window_registry_digest(&bad_upper_member_key),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );

    let mut bad_len_member_key = registry_ok.clone();
    bad_len_member_key.endpoint_scope_memberships.insert(
        ep_250.clone(),
        BTreeSet::from([String::from("site:ward-a")]),
    );
    assert_eq!(
        compute_window_registry_digest(&bad_len_member_key),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );

    let mut bad_upper_member_scope = registry_ok.clone();
    bad_upper_member_scope.endpoint_scope_memberships.insert(
        ep_249.clone(),
        BTreeSet::from([String::from("site:WARD-A")]),
    );
    assert_eq!(
        compute_window_registry_digest(&bad_upper_member_scope),
        Err(PatchError::InvalidField {
            field: "endpoint_scope_memberships",
        })
    );

    // Complete end-to-end admission path for the exact 249-byte endpoint ID with matching
    // 256-byte `device:{ep_249}` window succeeds cleanly, while uppercase / 250-byte IDs fail.
    let recovery = valid_recovery(Some(1_600))?;
    let template = RingTemplate {
        name: String::from("canary"),
        gate_policy: gate_policy(),
        default_window_revision_id: registry_ok.window_revision_id.clone(),
        default_window_registry_digest: registry_digest,
    };
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-canonical-249"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery.clone(),
        ring_specs: vec![RingBuildSpec {
            template,
            wave_cohorts: vec![(cohort_249, cohort_249_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let scopes = BTreeSet::from([String::from("*"), String::from("site:ward-a")]);
    let env = ExecutionEnvironment::PersistentHost;
    let pw_policy = PowerWakePolicy {
        allow_wake_on_lan: true,
        require_ac_power: true,
        min_battery_percent: 50,
    };
    let pw_state = EndpointPowerState {
        is_awake: true,
        on_ac_power: true,
        battery_percent: None,
    };
    let safety_ok = SafetyEvaluationInput {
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
    let base_req = EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: &ep_249,
        idempotency_key: "idem-admit",
        endpoint_scopes: &scopes,
        lease_revision: camp.revision(),
        lease_content_digest: camp.content_digest(),
        lease_epoch: camp.epoch(),
        endpoint_online: true,
        now_secs: 1_100,
        start_utc_secs: 1_100,
        max_duration_secs: 100,
        safe_stop_margin_secs: 50,
        window_registry: &registry_ok,
        candidate_recovery_plan: &recovery,
        environment: &env,
        power_policy: &pw_policy,
        power_state: &pw_state,
        safety_input: &safety_ok,
    };

    let admitted = camp.admit_endpoint_execution(&base_req)?;
    assert_eq!(admitted.window(), valid_device_window.interval);
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_id: "HOST-01",
            ..base_req.clone()
        }),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            endpoint_id: &ep_250,
            ..base_req
        }),
        Err(PatchError::InvalidField {
            field: "endpoint_id",
        })
    );

    Ok(())
}

#[test]
fn compliance_check_and_rollup_digests_use_registered_domain_tags_known_answer()
-> Result<(), PatchError> {
    use munio_contracts::digest::{
        DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG, DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
    };
    use munio_crypto::digest::try_sha256_domain;

    let t1 = tenant();
    let digest = default_content_digest();
    let policy_digest = Sha256Digest::from_bytes([0x55; 32]);
    let verifier = DeterministicPatchVerifier;
    let crypto = test_crypto_context(&verifier);
    let signer_id = principal("svc:evidence-signer-kat")?;
    let keys = signer_keys("evidence-signer-kat", 0x6C);
    let auth = [AuthorizedSigner {
        tenant_id: &t1,
        principal_id: &signer_id,
        purpose: SignerPurpose::ComplianceEvidence,
        trusted_keys: &keys,
    }];

    let camp =
        build_active_campaign_with_params("camp-domain-kat", 1, t1.clone(), digest, &["ep-1"])?;
    let mut ledger = EndpointExecutionLedger::new();
    let idemp = "kat-ep1-attempt-1";
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-1", idemp, camp.epoch(), st)?;
    }
    let Some(rec) = ledger.get(
        &t1,
        camp.campaign_id(),
        camp.revision(),
        digest,
        "ep-1",
        idemp,
    ) else {
        return Err(PatchError::InvalidField {
            field: "ledger_record",
        });
    };

    let meta_exec = ComplianceEvidenceMetadata {
        record_id: "ev-kat-exec",
        signer_id: &signer_id,
        policy_revision_digest: &policy_digest,
        collected_at_rfc3339: "2026-12-17T16:00:00Z",
        framework: "CIS",
        framework_version: "8.1",
        control_id: "CIS-7.3",
    };
    let exec_payload =
        build_patch_compliance_evidence_signing_payload(rec, crypto.expected_suite, &meta_exec)?;
    let exec_env = sign_envelope(SignatureDomain::Evidence, exec_payload, &keys)?;
    let emitted_exec = emit_patch_compliance_evidence_from_ledger(
        &ledger,
        &LedgerExecutionLookup {
            tenant_id: &t1,
            campaign_id: camp.campaign_id(),
            campaign_revision: camp.revision(),
            content_digest: digest,
            endpoint_id: "ep-1",
            idempotency_key: idemp,
        },
        &meta_exec,
        &exec_env,
        &auth,
        &crypto,
    )?;
    let (ev_exec, _, _) = emitted_exec.into_parts();
    let exec_json = ev_exec.record().to_canonical_string()?;

    let mut exec_obj = BTreeMap::new();
    exec_obj.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.compliance-check.v1")),
    );
    exec_obj.insert(
        String::from("campaign_id"),
        JsonValue::String(camp.campaign_id().to_owned()),
    );
    exec_obj.insert(
        String::from("content_digest"),
        JsonValue::String(format!("sha256:{}", digest.to_hex())),
    );
    exec_obj.insert(
        String::from("idempotency_key"),
        JsonValue::String(String::from(idemp)),
    );
    let exec_canonical = JsonValue::Object(exec_obj).to_canonical_string()?;
    let expected_exec_digest = try_sha256_domain(
        DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG,
        exec_canonical.as_bytes(),
    )?;
    let plain_exec_digest = try_sha256(exec_canonical.as_bytes())?;
    assert_ne!(expected_exec_digest, plain_exec_digest);
    assert!(exec_json.contains(&format!(
        "patch-campaign:rev-1:epoch-1:retry-1:attempt-4:exec-{}",
        expected_exec_digest.to_hex()
    )));
    assert!(!exec_json.contains(&plain_exec_digest.to_hex()));

    let meta_rollup = ComplianceEvidenceMetadata {
        record_id: "ev-kat-rollup",
        ..meta_exec
    };
    let lookup = LedgerEndpointRollupLookup {
        tenant_id: &t1,
        campaign_id: camp.campaign_id(),
        campaign_revision: camp.revision(),
        content_digest: digest,
        endpoint_id: "ep-1",
    };
    let rollup_payload = build_patch_compliance_rollup_evidence_signing_payload(
        &ledger,
        &lookup,
        crypto.expected_suite,
        &meta_rollup,
    )?;
    let rollup_env = sign_envelope(SignatureDomain::Evidence, rollup_payload, &keys)?;
    let emitted_rollup = emit_patch_compliance_rollup_evidence_from_ledger(
        &ledger,
        &lookup,
        &meta_rollup,
        &rollup_env,
        &auth,
        &crypto,
    )?;
    let (ev_rollup, _, _) = emitted_rollup.into_parts();
    let rollup_json = ev_rollup.record().to_canonical_string()?;

    let mut rollup_obj = BTreeMap::new();
    rollup_obj.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.compliance-rollup.v1")),
    );
    rollup_obj.insert(
        String::from("campaign_id"),
        JsonValue::String(camp.campaign_id().to_owned()),
    );
    rollup_obj.insert(
        String::from("content_digest"),
        JsonValue::String(format!("sha256:{}", digest.to_hex())),
    );
    let rollup_canonical = JsonValue::Object(rollup_obj).to_canonical_string()?;
    let expected_rollup_digest = try_sha256_domain(
        DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
        rollup_canonical.as_bytes(),
    )?;
    let plain_rollup_digest = try_sha256(rollup_canonical.as_bytes())?;
    assert_ne!(expected_rollup_digest, plain_rollup_digest);
    assert!(rollup_json.contains(&format!(
        "patch-campaign-rollup:rev-1:epoch-1:executions-1:rollup-{}",
        expected_rollup_digest.to_hex()
    )));
    assert!(!rollup_json.contains(&plain_rollup_digest.to_hex()));

    Ok(())
}

#[test]
fn existing_queued_execution_record_cannot_advance_after_promotion_outside_active_cohort()
-> Result<(), PatchError> {
    let policy = GatePolicy {
        min_success_rate: RationalThreshold {
            numerator: 50,
            denominator: 100,
        },
        max_failure_rate: Some(RationalThreshold {
            numerator: 0,
            denominator: 100,
        }),
        minimum_sample: 1,
        required_soak_secs: 60,
        max_evaluation_gap_secs: 600,
        default_signal_max_age_secs: 600,
        required_signals: vec![RequiredHealthSignal {
            signal_id: String::from("agent-health"),
            max_age_secs: 600,
        }],
    };
    let template = RingTemplate {
        name: String::from("canary"),
        gate_policy: policy,
        default_window_revision_id: String::from("win-promo-guard"),
        default_window_registry_digest: Sha256Digest::from_bytes([0x61; 32]),
    };
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-promo-existing-record"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: valid_recovery(Some(2_000))?,
        ring_specs: vec![RingBuildSpec {
            template,
            wave_cohorts: vec![
                cohort_with_digest(&["ep-w0-ok", "ep-w0-queued"])?,
                cohort_with_digest(&["ep-w1"])?,
            ],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let mut ledger = EndpointExecutionLedger::new();
    // Leave `ep-w0-queued` in `Queued` while `ep-w0-ok` completes so the initial batch meets its gate.
    let _ = test_record_delivery(
        &mut ledger,
        &camp,
        "ep-w0-queued",
        "key-w0-queued",
        camp.epoch(),
        EndpointExecutionState::Queued,
    )?;
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
        EndpointExecutionState::VerifiedSucceeded,
    ] {
        let _ = test_record_delivery(
            &mut ledger,
            &camp,
            "ep-w0-ok",
            "key-w0-ok",
            camp.epoch(),
            st,
        )?;
    }

    // Promote from the initial batch to the next batch; active cohort is now strictly `["ep-w1"]`.
    let sigs_start = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_000,
    }];
    let eval_soak = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_000,
        &sigs_start,
        &BTreeMap::new(),
        NONCE_A,
    )?;
    assert!(matches!(eval_soak.decision, GateDecision::Soaking { .. }));

    let sigs_done = [HealthSignalObservation {
        signal_id: "agent-health",
        status: Some(HealthPredicateStatus::Pass),
        observed_at_secs: 1_100,
    }];
    let eval = camp.evaluate_active_ring_gate_from_ledger(
        &mut ledger,
        1_100,
        &sigs_done,
        &BTreeMap::new(),
        NONCE_A,
    )?;
    assert!(matches!(eval.decision, GateDecision::Promote { .. }));
    assert_eq!(camp.active_wave_index(), 1);

    // An existing `Queued` record from the initial batch must NOT advance forward (`Dispatched`) now that
    // `ep-w0-queued` is outside the active cohort.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-w0-queued",
            "key-w0-queued",
            camp.epoch(),
            EndpointExecutionState::Dispatched,
        ),
        Err(PatchError::EndpointNotInActiveCohort {
            endpoint_id: String::from("ep-w0-queued"),
        })
    );

    // Terminal failure reporting on the prior-wave record remains allowed (non-forward state),
    // and the new active-cohort endpoint `ep-w1` advances normally.
    assert_eq!(
        test_record_delivery(
            &mut ledger,
            &camp,
            "ep-w0-queued",
            "key-w0-queued",
            camp.epoch(),
            EndpointExecutionState::FailedTerminal,
        )?,
        DeliveryOutcome::Transitioned
    );
    for st in [
        EndpointExecutionState::Queued,
        EndpointExecutionState::Dispatched,
        EndpointExecutionState::Applying,
    ] {
        let _ = test_record_delivery(&mut ledger, &camp, "ep-w1", "key-w1", camp.epoch(), st)?;
    }

    Ok(())
}

#[test]
fn verified_anchor_floor_cache_enforces_per_tenant_floor_bound_fail_closed()
-> Result<(), PatchError> {
    let t = tenant();
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-per-tenant-bound",
    )?);

    // Zero cap is rejected.
    assert_eq!(
        EndpointExecutionLedger::new()
            .with_max_anchor_floors_per_tenant(0)
            .err(),
        Some(PatchError::InvalidField {
            field: "max_anchor_floors_per_tenant",
        })
    );

    let mut ledger = EndpointExecutionLedger::new()
        .with_max_anchor_floors_per_tenant(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(ledger.max_anchor_floors_per_tenant(), 2);

    // Retire, reclaim, and offload 2 distinct campaigns up to the per-tenant verified floor cap.
    for (cid, rev) in [("camp-bound-1", 2_u64), ("camp-bound-2", 3_u64)] {
        archive.insert(t.clone(), cid, rev);
        ledger.record_retired_revision_high_water_mark(t.clone(), cid, rev)?;
        let _ = ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from(cid))])?;
        assert_eq!(
            ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
                t.clone(),
                String::from(cid),
            )])?,
            1
        );
    }
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .baseline_len_for_tenant(&t)?,
        2
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .cached_floor_len_for_tenant(&t)?,
        2
    );

    // Shrinking the cap below the already-tracked count is rejected; setting the exact count
    // succeeds.
    let mut shrink_probe = EndpointExecutionLedger::new()
        .with_max_anchor_floors_per_tenant(2)?
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        shrink_probe.effective_retired_revision_high_water_mark(&t, "camp-bound-1")?,
        Some(2)
    );
    assert_eq!(
        shrink_probe.with_max_anchor_floors_per_tenant(1).err(),
        Some(PatchError::InvalidField {
            field: "max_anchor_floors_per_tenant",
        })
    );
    let mut ledger = ledger.with_max_anchor_floors_per_tenant(2)?;
    assert_eq!(ledger.max_anchor_floors_per_tenant(), 2);

    // Updating an already-tracked campaign key at cap succeeds without increasing key count.
    archive.insert(t.clone(), "camp-bound-1", 4);
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-bound-1", 4)?;
    let _ =
        ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-bound-1"))])?;
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-bound-1"),
        )])?,
        1
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .baseline_len_for_tenant(&t)?,
        2
    );

    // Offloading a 3rd distinct campaign exceeds max_anchor_floors_per_tenant and fails closed
    // before sealing onto the external anchor.
    let gen_before = anchor.anchor_checkpoint(&t)?.map_or(0, |cp| cp.generation);
    archive.insert(t.clone(), "camp-bound-3", 1);
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-bound-3", 1)?;
    let _ =
        ledger.reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-bound-3"))])?;
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-bound-3"),
        )]),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(
        anchor.anchor_checkpoint(&t)?.map_or(0, |cp| cp.generation),
        gen_before
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .baseline_len_for_tenant(&t)?,
        2
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .cached_floor_len_for_tenant(&t)?,
        2
    );

    // If an external peer seals a 3rd distinct key directly on the shared anchor, reads,
    // replacement attachment, archive replacement, and migration all fail closed on the bound.
    archive.insert(t.clone(), "camp-external-3", 7);
    let _ = anchor.seal_reclaimed_floors(&t, &[(String::from("camp-external-3"), 7)])?;
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-bound-1"),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(
        ledger.set_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(
        ledger
            .set_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    let dst_anchor = Arc::new(InMemoryDurableRetiredFloorAnchor::with_anchor_id(
        "anchor-dst-bound",
    )?);
    assert_eq!(
        ledger.migrate_durable_floor_anchor(
            Arc::clone(&dst_anchor) as Arc<dyn DurableRetiredFloorAnchor>
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    // Raising the bound allows reading and verifying all 3 floors cleanly.
    let mut raised = ledger.with_max_anchor_floors_per_tenant(3)?;
    assert_eq!(
        raised.effective_retired_revision_high_water_mark(&t, "camp-external-3")?,
        Some(7)
    );
    assert_eq!(
        raised
            .verified_anchor_floor_cache
            .baseline_len_for_tenant(&t)?,
        3
    );

    // Direct cache helpers also enforce max_floors_per_tenant atomically.
    let cache = super::archive::VerifiedAnchorFloorCache::new();
    let cp = anchor
        .anchor_checkpoint(&t)?
        .ok_or(PatchError::InvalidField {
            field: "checkpoint",
        })?;
    let oversized = BTreeMap::from([
        (String::from("k1"), 1_u64),
        (String::from("k2"), 2_u64),
        (String::from("k3"), 3_u64),
    ]);
    let no_pinned = BTreeMap::new();
    assert_eq!(
        cache.insert_verified(&t, cp.clone(), oversized.clone(), &no_pinned, 4, 2),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(cache.baseline_len_for_tenant(&t)?, 0);
    assert_eq!(
        cache.verify_and_record_floor_baselines_batch(
            &BTreeMap::from([(t.clone(), oversized.clone())]),
            2,
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(
        cache.replace_observed_checkpoints_and_baselines(
            &BTreeMap::from([(t.clone(), cp.clone())]),
            &BTreeMap::from([(t.clone(), oversized)]),
            4,
            2,
        ),
        Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: 2,
        })
    );
    assert_eq!(cache.baseline_len_for_tenant(&t)?, 0);

    // Exact boundary (`len == max_floors_per_tenant`) must succeed on both batch and replace paths.
    let exact_limit = BTreeMap::from([(String::from("k1"), 1_u64), (String::from("k2"), 2_u64)]);
    cache.verify_and_record_floor_baselines_batch(
        &BTreeMap::from([(t.clone(), exact_limit.clone())]),
        2,
    )?;
    assert_eq!(cache.baseline_len_for_tenant(&t)?, 2);
    cache.replace_observed_checkpoints_and_baselines(
        &BTreeMap::from([(t.clone(), cp)]),
        &BTreeMap::from([(t.clone(), exact_limit)]),
        4,
        2,
    )?;
    assert_eq!(cache.baseline_len_for_tenant(&t)?, 2);

    Ok(())
}

#[test]
fn durable_anchor_read_and_offload_tolerate_concurrent_seals_without_weakening_integrity()
-> Result<(), PatchError> {
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SealTrigger {
        None,
        BeforeExport,
        BeforeAnchoredFloor,
        BeforeAnchoredFloorLieHigherThanExport,
        BeforePostSealAnchoredFloor,
        BeforePostSealAnchoredFloorLieLower,
        BeforePostSealAnchoredFloorLieHigherThanRefresh,
    }

    struct ConcurrentSealAnchor {
        inner: InMemoryDurableRetiredFloorAnchor,
        trigger: Mutex<SealTrigger>,
        pending_seal: Mutex<Option<(TenantId, String, u64)>>,
        override_point_read: Mutex<Option<Option<u64>>>,
    }

    impl ConcurrentSealAnchor {
        fn new(id: &str) -> Result<Self, PatchError> {
            Ok(Self {
                inner: InMemoryDurableRetiredFloorAnchor::with_anchor_id(id)?,
                trigger: Mutex::new(SealTrigger::None),
                pending_seal: Mutex::new(None),
                override_point_read: Mutex::new(None),
            })
        }

        fn arm(
            &self,
            trigger: SealTrigger,
            tenant_id: &TenantId,
            campaign_id: &str,
            floor: u64,
            override_point_read: Option<Option<u64>>,
        ) {
            if let Ok(mut g) = self.trigger.lock() {
                *g = trigger;
            }
            if let Ok(mut g) = self.pending_seal.lock() {
                *g = Some((tenant_id.clone(), campaign_id.to_owned(), floor));
            }
            if let Ok(mut g) = self.override_point_read.lock() {
                *g = override_point_read;
            }
        }

        fn fire_pending_seal(&self) -> Result<(), PatchError> {
            let seal = self.pending_seal.lock().ok().and_then(|mut g| g.take());
            if let Some((tenant_id, campaign_id, floor)) = seal {
                let _ = self
                    .inner
                    .seal_reclaimed_floors(&tenant_id, &[(campaign_id, floor)])?;
            }
            Ok(())
        }
    }

    impl DurableRetiredFloorAnchor for ConcurrentSealAnchor {
        fn anchor_id(&self) -> &str {
            self.inner.anchor_id()
        }

        fn anchor_checkpoint(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            self.inner.anchor_checkpoint(tenant_id)
        }

        fn verify_checkpoint_continuity(
            &self,
            tenant_id: &TenantId,
            prior: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            self.inner.verify_checkpoint_continuity(tenant_id, prior)
        }

        fn seal_reclaimed_floors(
            &self,
            tenant_id: &TenantId,
            entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            self.inner.seal_reclaimed_floors(tenant_id, entries)
        }

        fn anchored_floor(
            &self,
            tenant_id: &TenantId,
            campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            let current_trigger = self.trigger.lock().map(|g| *g).unwrap_or(SealTrigger::None);
            match current_trigger {
                SealTrigger::BeforeAnchoredFloor
                | SealTrigger::BeforePostSealAnchoredFloor
                | SealTrigger::BeforePostSealAnchoredFloorLieLower
                | SealTrigger::BeforePostSealAnchoredFloorLieHigherThanRefresh
                | SealTrigger::BeforeAnchoredFloorLieHigherThanExport => {
                    self.fire_pending_seal()?;
                }
                _ => {}
            }
            if let Ok(mut g) = self.override_point_read.lock()
                && let Some(forced) = g.take()
            {
                return Ok(forced);
            }
            self.inner.anchored_floor(tenant_id, campaign_id)
        }

        fn export_tenant_floors(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            let current_trigger = self.trigger.lock().map(|g| *g).unwrap_or(SealTrigger::None);
            if current_trigger == SealTrigger::BeforeExport {
                self.fire_pending_seal()?;
            }
            self.inner.export_tenant_floors(tenant_id)
        }

        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            self.inner.list_sealed_tenants()
        }

        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            self.inner.migration_fence_state()
        }

        fn begin_migration_fence(
            &self,
            destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            self.inner.begin_migration_fence(destination_anchor_id)
        }

        fn commit_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.commit_migration_fence(fence)
        }

        fn abort_migration_fence(
            &self,
            fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            self.inner.abort_migration_fence(fence)
        }
    }

    let t = tenant();
    let archive = Arc::new(TestRetiredArchive::new());
    let anchor = Arc::new(ConcurrentSealAnchor::new("anchor-concurrent-seal")?);
    let mut ledger = EndpointExecutionLedger::new()
        .with_retired_campaign_archive(Arc::clone(&archive) as Arc<dyn RetiredCampaignArchive>)?
        .with_durable_floor_anchor(Arc::clone(&anchor) as Arc<dyn DurableRetiredFloorAnchor>)?;

    // 1. Concurrent first seal (gen 0 -> gen 1) between anchor_checkpoint(None) and
    //    anchored_floor(Some(4)) succeeds atomically.
    archive.insert(t.clone(), "camp-first", 4);
    anchor.arm(SealTrigger::BeforeAnchoredFloor, &t, "camp-first", 4, None);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-first")?,
        Some(4)
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .observed_checkpoint(&t)?
            .map(|cp| cp.generation),
        Some(1)
    );

    // 2. Concurrent seal between anchor_checkpoint (gen 1, cache HIT) and anchored_floor (now
    //    floor 7 at gen 2) falls through to verified export and returns the newer floor 7.
    archive.insert(t.clone(), "camp-first", 7);
    anchor.arm(SealTrigger::BeforeAnchoredFloor, &t, "camp-first", 7, None);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-first")?,
        Some(7)
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .observed_checkpoint(&t)?
            .map(|cp| cp.generation),
        Some(2)
    );

    // 3. Concurrent seal between anchored_floor (returns 7 on cache miss) and
    //    export_tenant_floors (advances to gen 3 with floor 11) returns the verified export's 11
    //    and advances observed checkpoint to gen 3.
    archive.insert(t.clone(), "camp-first", 11);
    ledger.verified_anchor_floor_cache.clear_floor_entries()?;
    anchor.arm(SealTrigger::BeforeExport, &t, "camp-first", 11, None);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-first")?,
        Some(11)
    );
    assert_eq!(
        ledger
            .verified_anchor_floor_cache
            .observed_checkpoint(&t)?
            .map(|cp| cp.generation),
        Some(3)
    );

    // 4. Adversarial: even when checkpoint advances concurrently, a point-read claiming a floor
    //    HIGHER than the newer verified export MUST fail closed.
    ledger.verified_anchor_floor_cache.clear_floor_entries()?;
    anchor.arm(
        SealTrigger::BeforeAnchoredFloorLieHigherThanExport,
        &t,
        "camp-first",
        12,
        Some(Some(99)),
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-first"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );

    // 5. Concurrent seal between export_tenant_floors and post-seal anchored_floor inside
    //    offload_reclaimed_watermarks_to_durable_anchor succeeds via refreshed export.
    archive.insert(t.clone(), "camp-offload-race", 2);
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-offload-race", 2)?;
    let _ = ledger
        .reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-offload-race"))])?;
    archive.insert(t.clone(), "camp-offload-race", 5);
    anchor.arm(
        SealTrigger::BeforePostSealAnchoredFloor,
        &t,
        "camp-offload-race",
        5,
        None,
    );
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-offload-race"),
        )])?,
        1
    );
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-offload-race")?,
        Some(5)
    );

    // 6. Adversarial during offload: even with concurrent advancement, anchored_floor < exported
    //    or anchored_floor > refreshed_floor fails closed.
    archive.insert(t.clone(), "camp-offload-lie-low", 3);
    ledger.record_retired_revision_high_water_mark(t.clone(), "camp-offload-lie-low", 3)?;
    let _ = ledger
        .reclaim_archived_retired_markers(&[(t.clone(), String::from("camp-offload-lie-low"))])?;
    anchor.arm(
        SealTrigger::BeforePostSealAnchoredFloorLieLower,
        &t,
        "camp-offload-lie-low",
        6,
        Some(Some(1)),
    );
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-offload-lie-low"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );
    anchor.arm(
        SealTrigger::BeforePostSealAnchoredFloorLieHigherThanRefresh,
        &t,
        "camp-offload-lie-low",
        7,
        Some(Some(99)),
    );
    assert_eq!(
        ledger.offload_reclaimed_watermarks_to_durable_anchor(&[(
            t.clone(),
            String::from("camp-offload-lie-low"),
        )]),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
        })
    );

    // 7. Concurrent seal on a newly added campaign key (point read sees None, export sees Some(8))
    //    succeeds and returns Some(8).
    archive.insert(t.clone(), "camp-brand-new", 8);
    ledger.verified_anchor_floor_cache.clear_floor_entries()?;
    anchor.arm(SealTrigger::BeforeExport, &t, "camp-brand-new", 8, None);
    assert_eq!(
        ledger.effective_retired_revision_high_water_mark(&t, "camp-brand-new")?,
        Some(8)
    );

    Ok(())
}

#[test]
fn concurrent_first_seal_recheck_rejects_invalid_or_mismatched_checkpoint() -> Result<(), PatchError>
{
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RecheckProbeAnchor {
        id: String,
        recheck_cp: DurableFloorAnchorCheckpoint,
        checkpoint_calls: AtomicUsize,
    }

    impl DurableRetiredFloorAnchor for RecheckProbeAnchor {
        fn anchor_id(&self) -> &str {
            &self.id
        }

        fn anchor_checkpoint(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
            let call = self.checkpoint_calls.fetch_add(1, Ordering::AcqRel);
            if call == 0 {
                Ok(None)
            } else {
                Ok(Some(self.recheck_cp.clone()))
            }
        }

        fn verify_checkpoint_continuity(
            &self,
            _tenant_id: &TenantId,
            _prior: &DurableFloorAnchorCheckpoint,
        ) -> Result<bool, PatchError> {
            Ok(false)
        }

        fn seal_reclaimed_floors(
            &self,
            _tenant_id: &TenantId,
            _entries: &[(String, u64)],
        ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "seal not expected",
            })
        }

        fn anchored_floor(
            &self,
            _tenant_id: &TenantId,
            _campaign_id: &str,
        ) -> Result<Option<u64>, PatchError> {
            Ok(Some(4))
        }

        fn export_tenant_floors(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<ExportedTenantFloors>, PatchError> {
            Ok(None)
        }

        fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
            Ok(BTreeSet::new())
        }

        fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
            Ok(FloorAnchorMigrationState::Active)
        }

        fn begin_migration_fence(
            &self,
            _destination_anchor_id: &str,
        ) -> Result<FloorAnchorMigrationFence, PatchError> {
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "migration not expected",
            })
        }

        fn commit_migration_fence(
            &self,
            _fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "migration not expected",
            })
        }

        fn abort_migration_fence(
            &self,
            _fence: &FloorAnchorMigrationFence,
        ) -> Result<(), PatchError> {
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "migration not expected",
            })
        }
    }

    let t = tenant();
    let real_other = InMemoryDurableRetiredFloorAnchor::with_anchor_id("other-anchor")?;
    let valid_mismatched_cp =
        real_other.seal_reclaimed_floors(&t, &[(String::from("camp-recheck"), 4)])?;

    // Case A: structurally valid rechecked checkpoint whose anchor_id mismatches the attached anchor.
    let mismatch_anchor = Arc::new(RecheckProbeAnchor {
        id: String::from("recheck-anchor"),
        recheck_cp: valid_mismatched_cp.clone(),
        checkpoint_calls: AtomicUsize::new(0),
    });
    let mut ledger_mismatch = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(mismatch_anchor as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        ledger_mismatch.effective_retired_revision_high_water_mark(&t, "camp-recheck"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
        })
    );

    // Case B: matching anchor_id, but invalid checkpoint (generation == 0 fails validate()).
    let invalid_same_anchor_cp = DurableFloorAnchorCheckpoint {
        anchor_id: String::from("recheck-anchor"),
        generation: 0,
        history_digest: valid_mismatched_cp.history_digest,
        floors_state_digest: valid_mismatched_cp.floors_state_digest,
    };
    let invalid_anchor = Arc::new(RecheckProbeAnchor {
        id: String::from("recheck-anchor"),
        recheck_cp: invalid_same_anchor_cp,
        checkpoint_calls: AtomicUsize::new(0),
    });
    let mut ledger_invalid = EndpointExecutionLedger::new()
        .with_durable_floor_anchor(invalid_anchor as Arc<dyn DurableRetiredFloorAnchor>)?;
    assert_eq!(
        ledger_invalid.effective_retired_revision_high_water_mark(&t, "camp-recheck"),
        Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
        })
    );

    Ok(())
}

#[test]
fn verify_admission_ticket_enforces_window_validity_active_wave_and_all_bound_fields()
-> Result<(), PatchError> {
    let mut ledger = EndpointExecutionLedger::new();
    let camp = build_active_campaign_with_params(
        "camp-ticket-unit",
        1,
        tenant(),
        default_content_digest(),
        &["ep-1"],
    )?;

    // 1. Missing ticket fails closed on new `Queued` delivery.
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            1_100,
            EndpointExecutionState::Queued,
            None,
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "forward dispatch requires an admission ticket",
        })
    );

    // 2. Degenerate (start == end) and inverted (start > end) window intervals fail closed.
    for (start_utc, end_utc) in [(1_000, 1_000), (1_001, 1_000)] {
        let mut bad_win = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_win.window = WindowInterval { start_utc, end_utc };
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(bad_win),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window interval is invalid",
            })
        );
    }

    // 2b. Structural ticket validity bound violations fail closed independently.
    for (issued_at_secs, not_before_secs, not_after_secs) in [
        (1_201, 1_200, 1_900), // issued_at_secs > not_before_secs
        (900, 999, 1_900),     // not_before_secs < window.start_utc (1_000)
        (1_000, 1_501, 1_500), // not_before_secs > not_after_secs
        (1_000, 1_000, 2_000), // not_after_secs >= window.end_utc (2_000)
    ] {
        let mut bad_bounds = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_bounds.issued_at_secs = issued_at_secs;
        bad_bounds.not_before_secs = not_before_secs;
        bad_bounds.not_after_secs = not_after_secs;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(bad_bounds),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket validity bounds are invalid",
            })
        );
    }

    // 2c. Temporal consumption bounds fail closed on forward dispatch (`now_secs` before
    //     issuance, before `not_before_secs`, at/after `window.end_utc`, or past `not_after_secs`).
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.issued_at_secs = 1_100;
        t.not_before_secs = 1_200;
        t.not_after_secs = 1_800;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_099,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket cannot be consumed before issuance",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.issued_at_secs = 1_100;
        t.not_before_secs = 1_200;
        t.not_after_secs = 1_800;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_199,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket cannot be consumed before admitted execution start",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.issued_at_secs = 1_100;
        t.not_before_secs = 1_200;
        t.not_after_secs = 1_800;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_801,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket has expired past latest fit start",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.issued_at_secs = 1_100;
        t.not_before_secs = 1_200;
        t.not_after_secs = 1_800;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                2_000,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket maintenance window has closed",
            })
        );
    }

    // 3. Each individual bound field mismatch fails closed with its exact reason.
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.tenant_id = TenantId::from_bytes([0x99; 16]);
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket tenant does not match campaign tenant",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.campaign_id = String::from("camp-wrong");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket campaign_id does not match campaign",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.campaign_revision = camp.revision() + 1;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket revision does not match campaign revision",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.content_digest = Sha256Digest::from_bytes([0xee; 32]);
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket content_digest does not match campaign content digest",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.endpoint_id = String::from("ep-other");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket endpoint_id does not match target endpoint",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.idempotency_key = String::from("idem-other");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket idempotency_key does not match execution key",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.campaign_epoch = 2;
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket epoch does not match presented campaign epoch",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.window_revision_id = String::from("win-other");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window revision does not match active wave",
            })
        );
    }
    {
        let mut t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        t.window_registry_digest = Sha256Digest::from_bytes([0xdd; 32]);
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                1_100,
                EndpointExecutionState::Queued,
                Some(t),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window registry digest does not match active wave",
            })
        );
    }

    // Valid ticket queues the record, and getters expose every bound field accurately,
    // including non-unit revision, epoch, and temporal validity bounds.
    let mut non_unit_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 2);
    non_unit_t.campaign_revision = 3;
    non_unit_t.issued_at_secs = 1_050;
    non_unit_t.not_before_secs = 1_100;
    non_unit_t.not_after_secs = 1_800;
    assert_eq!(non_unit_t.campaign_revision(), 3);
    assert_eq!(non_unit_t.campaign_epoch(), 2);
    assert_eq!(non_unit_t.idempotency_key(), "idem-t1");
    assert_eq!(non_unit_t.issued_at_secs(), 1_050);
    assert_eq!(non_unit_t.not_before_secs(), 1_100);
    assert_eq!(non_unit_t.not_after_secs(), 1_800);

    let mut valid_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    valid_t.issued_at_secs = 1_050;
    valid_t.not_before_secs = 1_100;
    valid_t.not_after_secs = 1_800;
    assert_eq!(valid_t.tenant_id(), camp.tenant_id());
    assert_eq!(valid_t.campaign_id(), camp.campaign_id());
    assert_eq!(valid_t.campaign_revision(), camp.revision());
    assert_eq!(valid_t.content_digest(), camp.content_digest());
    assert_eq!(valid_t.endpoint_id(), "ep-1");
    assert_eq!(valid_t.idempotency_key(), "idem-t1");
    assert_eq!(valid_t.campaign_epoch(), 1);
    assert_eq!(valid_t.window_revision_id(), "win-rev-1");
    assert_eq!(
        valid_t.window_registry_digest(),
        camp.active_wave().map_or(
            Sha256Digest::from_bytes([0u8; 32]),
            CampaignWave::window_registry_digest
        )
    );
    assert_eq!(valid_t.window(), default_admitted_window());
    assert_eq!(valid_t.issued_at_secs(), 1_050);
    assert_eq!(valid_t.not_before_secs(), 1_100);
    assert_eq!(valid_t.not_after_secs(), 1_800);

    // Exact `not_before_secs` succeeds on `Queued`.
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            1_100,
            EndpointExecutionState::Queued,
            Some(valid_t),
        )?,
        DeliveryOutcome::AcceptedNew
    );

    // 5. Exact same-state, same-epoch forward replay succeeds with `None` (even after the window
    //    has closed), while a mismatched optional ticket on replay fails closed, and advancing to
    //    `Dispatched` still requires a valid, unexpired ticket bound to the original window.
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::Queued,
            None,
        )?,
        DeliveryOutcome::Deduplicated
    );
    {
        let mut wrong_rev_replay = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        wrong_rev_replay.window_revision_id = String::from("win-rev-other");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                5_000,
                EndpointExecutionState::Queued,
                Some(wrong_rev_replay),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window revision does not match recorded execution binding",
            })
        );
    }
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            1_100,
            EndpointExecutionState::Dispatched,
            None,
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "forward dispatch requires an admission ticket",
        })
    );
    let mut alt_window_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    alt_window_t.window = WindowInterval {
        start_utc: 2_000,
        end_utc: 3_000,
    };
    alt_window_t.issued_at_secs = 2_000;
    alt_window_t.not_before_secs = 2_000;
    alt_window_t.not_after_secs = 2_900;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            2_100,
            EndpointExecutionState::Dispatched,
            Some(alt_window_t),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    // Exact `not_after_secs` succeeds on `Dispatched`.
    let mut exact_end_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    exact_end_t.issued_at_secs = 1_100;
    exact_end_t.not_before_secs = 1_200;
    exact_end_t.not_after_secs = 1_800;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            1_800,
            EndpointExecutionState::Dispatched,
            Some(exact_end_t),
        )?,
        DeliveryOutcome::Transitioned
    );

    // 6. Non-forward transition and dedup reject mismatched optional ticket fields (including
    //    `window`, `window_revision_id`, `window_registry_digest`, and `idempotency_key`) and
    //    accept a matching ticket or `None`.
    let mut bad_term_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    bad_term_t.window = WindowInterval {
        start_utc: 3_000,
        end_utc: 4_000,
    };
    bad_term_t.issued_at_secs = 3_000;
    bad_term_t.not_before_secs = 3_000;
    bad_term_t.not_after_secs = 3_900;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(bad_term_t),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    {
        let mut bad_rev = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_rev.window_revision_id = String::from("win-rev-wrong");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                5_000,
                EndpointExecutionState::FailedTerminal,
                Some(bad_rev),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window revision does not match recorded execution binding",
            })
        );
    }
    {
        let mut bad_dig = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_dig.window_registry_digest = Sha256Digest::from_bytes([0xaa; 32]);
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                5_000,
                EndpointExecutionState::FailedTerminal,
                Some(bad_dig),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window registry digest does not match recorded execution binding",
            })
        );
    }
    let good_term_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(good_term_t),
        )?,
        DeliveryOutcome::Transitioned
    );
    let mut bad_dedup_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    bad_dedup_t.endpoint_id = String::from("ep-other");
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(bad_dedup_t),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket endpoint_id does not match target endpoint",
        })
    );
    let good_dedup_t = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(good_dedup_t),
        )?,
        DeliveryOutcome::Deduplicated
    );

    // 7. Compacted tombstone preserves `admitted_window`, `admitted_window_revision_id`, and
    //    `admitted_window_registry_digest` across dedup and recovery transition.
    assert_eq!(
        ledger.compact_terminal_records_for_tenant(camp.tenant_id()),
        1
    );
    let mut bad_tomb_dedup = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    bad_tomb_dedup.window = WindowInterval {
        start_utc: 9_000,
        end_utc: 9_500,
    };
    bad_tomb_dedup.issued_at_secs = 9_000;
    bad_tomb_dedup.not_before_secs = 9_000;
    bad_tomb_dedup.not_after_secs = 9_400;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(bad_tomb_dedup),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    {
        let mut bad_tomb_rev = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_tomb_rev.window_revision_id = String::from("win-rev-wrong");
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                5_000,
                EndpointExecutionState::FailedTerminal,
                Some(bad_tomb_rev),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window revision does not match recorded execution binding",
            })
        );
    }
    {
        let mut bad_tomb_dig = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
        bad_tomb_dig.window_registry_digest = Sha256Digest::from_bytes([0xbb; 32]);
        assert_eq!(
            ledger.record_delivery(
                &camp,
                "ep-1",
                "idem-t1",
                1,
                5_000,
                EndpointExecutionState::FailedTerminal,
                Some(bad_tomb_dig),
            ),
            Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window registry digest does not match recorded execution binding",
            })
        );
    }
    let good_tomb_dedup = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::FailedTerminal,
            Some(good_tomb_dedup),
        )?,
        DeliveryOutcome::Deduplicated
    );
    let mut bad_tomb_recov = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    bad_tomb_recov.window = WindowInterval {
        start_utc: 9_000,
        end_utc: 9_500,
    };
    bad_tomb_recov.issued_at_secs = 9_000;
    bad_tomb_recov.not_before_secs = 9_000;
    bad_tomb_recov.not_after_secs = 9_400;
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(bad_tomb_recov),
        ),
        Err(PatchError::InvalidAdmissionTicket {
            reason: "admission ticket window does not match recorded execution window",
        })
    );
    let good_tomb_recov = test_admission_ticket(&camp, "ep-1", "idem-t1", 1);
    assert_eq!(
        ledger.record_delivery(
            &camp,
            "ep-1",
            "idem-t1",
            1,
            5_000,
            EndpointExecutionState::RecoveredAfterFailure,
            Some(good_tomb_recov),
        )?,
        DeliveryOutcome::Transitioned
    );
    Ok(())
}

#[test]
fn admission_ticket_validity_bounds_and_idempotency_key_enforced_end_to_end()
-> Result<(), PatchError> {
    let cohort = BTreeSet::from([String::from("ep-1")]);
    let cohort_digest = compute_cohort_digest(&cohort)?;
    let scopes = BTreeSet::from([String::from("scope:all")]);
    let reg = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: String::from("win-rev-bounds"),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("scope:all"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            interval: WindowInterval::new(1_000, 2_000)?,
        }],
        endpoint_scope_memberships: BTreeMap::from([(String::from("ep-1"), scopes.clone())]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let reg_digest = compute_window_registry_digest(&reg)?;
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
    let env = ExecutionEnvironment::PersistentHost;

    // 1. Standard window-bounded ticket + idempotency key validation.
    let recovery_atomic = valid_recovery(None)?;
    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-ticket-bounds"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery_atomic.clone(),
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-rev-bounds"),
                default_window_registry_digest: reg_digest,
            },
            wave_cohorts: vec![(cohort.clone(), cohort_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let base_req = || EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-bound-1",
        endpoint_scopes: &scopes,
        lease_epoch: 1,
        lease_revision: 1,
        lease_content_digest: default_content_digest(),
        endpoint_online: true,
        now_secs: 1_050,
        start_utc_secs: 1_100,
        max_duration_secs: 120,
        safe_stop_margin_secs: 80,
        window_registry: &reg,
        candidate_recovery_plan: &recovery_atomic,
        environment: &env,
        power_policy: &power_policy,
        power_state: &power_state,
        safety_input: &safety_input,
    };

    // Empty, whitespace, and oversized idempotency_key fail closed; exact max succeeds.
    for bad_key in ["", "   "] {
        assert_eq!(
            camp.admit_endpoint_execution(&EndpointAdmissionRequest {
                idempotency_key: bad_key,
                ..base_req()
            }),
            Err(PatchError::InvalidField {
                field: "idempotency_key",
            })
        );
    }
    let over_key = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES + 1);
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            idempotency_key: &over_key,
            ..base_req()
        }),
        Err(PatchError::InvalidField {
            field: "idempotency_key",
        })
    );
    let exact_key = "k".repeat(MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES);
    let exact_key_ticket = camp.admit_endpoint_execution(&EndpointAdmissionRequest {
        idempotency_key: &exact_key,
        ..base_req()
    })?;
    assert_eq!(exact_key_ticket.idempotency_key(), exact_key);

    // Minted ticket binds issued_at=1_050, not_before=1_100, not_after=2_000-(120+80)=1_800.
    let ticket = camp.admit_endpoint_execution(&base_req())?;
    assert_eq!(ticket.issued_at_secs(), 1_050);
    assert_eq!(ticket.not_before_secs(), 1_100);
    assert_eq!(ticket.not_after_secs(), 1_800);

    // Zero duration + zero margin caps not_after_secs at window.end_utc - 1 (1_999).
    let zero_dur_ticket = camp.admit_endpoint_execution(&EndpointAdmissionRequest {
        max_duration_secs: 0,
        safe_stop_margin_secs: 0,
        ..base_req()
    })?;
    assert_eq!(zero_dur_ticket.not_after_secs(), 1_999);

    // Exact single-second validity boundary (`not_before_secs == not_after_secs == 1_800`)
    // is valid and must be accepted by `record_delivery` at `now_secs = 1_800`.
    let boundary_ticket = camp.admit_endpoint_execution(&EndpointAdmissionRequest {
        now_secs: 1_800,
        start_utc_secs: 1_800,
        ..base_req()
    })?;
    assert_eq!(boundary_ticket.issued_at_secs(), 1_800);
    assert_eq!(boundary_ticket.not_before_secs(), 1_800);
    assert_eq!(boundary_ticket.not_after_secs(), 1_800);
    let mut boundary_ledger = EndpointExecutionLedger::new();
    let outcome = boundary_ledger.record_delivery(
        &camp,
        "ep-1",
        "idem-bound-1",
        camp.epoch(),
        1_800,
        EndpointExecutionState::Queued,
        Some(boundary_ticket),
    )?;
    assert_eq!(outcome, DeliveryOutcome::AcceptedNew);

    // 2. UninstallWindowed recovery expiration tightens `not_after_secs` below window end:
    //    uninstall expires at 1_750 => max completion is 1_749 => latest start = 1_749 - 200 = 1_549.
    let recovery_windowed = valid_recovery(Some(1_750))?;
    let mut camp_win_rec = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-ticket-rec-exp"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery_windowed.clone(),
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-rev-bounds"),
                default_window_registry_digest: reg_digest,
            },
            wave_cohorts: vec![(cohort.clone(), cohort_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_win_rec.activate()?;
    let rec_bounded_ticket = camp_win_rec.admit_endpoint_execution(&EndpointAdmissionRequest {
        candidate_recovery_plan: &recovery_windowed,
        ..base_req()
    })?;
    assert_eq!(rec_bounded_ticket.not_after_secs(), 1_549);

    // 3. TestedReversal fixture max_age tightens `not_after_secs` below window end:
    //    valid_recovery fixture is verified_at=900, max_age=800 => max completion 1_700
    //    => latest start = 1_700 - 200 = 1_500.
    let mut recovery_short_fixture = valid_recovery(None)?;
    recovery_short_fixture.max_fixture_age_secs = Some(800);
    let mut camp_fix_rec = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-ticket-fix-exp"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery_short_fixture.clone(),
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: String::from("win-rev-bounds"),
                default_window_registry_digest: reg_digest,
            },
            wave_cohorts: vec![(cohort, cohort_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp_fix_rec.activate()?;
    let fix_bounded_ticket = camp_fix_rec.admit_endpoint_execution(&EndpointAdmissionRequest {
        candidate_recovery_plan: &recovery_short_fixture,
        ..base_req()
    })?;
    assert_eq!(fix_bounded_ticket.not_after_secs(), 1_500);
    Ok(())
}

#[test]
fn campaign_revision_and_admission_request_enforce_window_and_scope_limits()
-> Result<(), PatchError> {
    let cohort = BTreeSet::from([String::from("ep-1")]);
    let cohort_digest = compute_cohort_digest(&cohort)?;
    let recovery = valid_recovery(None)?;

    // 1. CampaignRevision::new accepts exact MAX_WINDOW_REVISION_ID_BYTES and rejects +1.
    let exact_rev_id = "w".repeat(MAX_WINDOW_REVISION_ID_BYTES);
    let mut exact_scopes = BTreeSet::new();
    for i in 0..MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT {
        exact_scopes.insert(format!("scope:{i:03}"));
    }
    let reg = MaintenanceWindowRegistry {
        tenant_id: tenant(),
        window_revision_id: exact_rev_id.clone(),
        windows: vec![ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant(),
                target_scope: String::from("scope:000"),
            },
            gate_policy_digest: Sha256Digest::from_bytes([0x11; 32]),
            interval: WindowInterval::new(1_000, 2_000)?,
        }],
        endpoint_scope_memberships: BTreeMap::from([(String::from("ep-1"), exact_scopes.clone())]),
        pinned_timezone_digests: BTreeMap::new(),
    };
    let reg_digest = compute_window_registry_digest(&reg)?;

    let mut camp = CampaignRevision::new(CampaignRevisionSpec {
        campaign_id: String::from("camp-win-cap"),
        revision: 1,
        tenant_id: tenant(),
        catalog_snapshot_id: String::from("snap-1"),
        artifact_ids: BTreeSet::from([String::from("pkg-1")]),
        content_digest: default_content_digest(),
        recovery_plan: recovery.clone(),
        ring_specs: vec![RingBuildSpec {
            template: RingTemplate {
                name: String::from("r0"),
                gate_policy: gate_policy(),
                default_window_revision_id: exact_rev_id,
                default_window_registry_digest: reg_digest,
            },
            wave_cohorts: vec![(cohort.clone(), cohort_digest)],
        }],
        strict_stop: true,
        now_secs: 1_000,
    })?;
    camp.activate()?;

    let over_rev_id = "w".repeat(MAX_WINDOW_REVISION_ID_BYTES + 1);
    assert_eq!(
        CampaignRevision::new(CampaignRevisionSpec {
            campaign_id: String::from("camp-win-cap-over"),
            revision: 1,
            tenant_id: tenant(),
            catalog_snapshot_id: String::from("snap-1"),
            artifact_ids: BTreeSet::from([String::from("pkg-1")]),
            content_digest: default_content_digest(),
            recovery_plan: recovery.clone(),
            ring_specs: vec![RingBuildSpec {
                template: RingTemplate {
                    name: String::from("r0"),
                    gate_policy: gate_policy(),
                    default_window_revision_id: over_rev_id,
                    default_window_registry_digest: reg_digest,
                },
                wave_cohorts: vec![(cohort, cohort_digest)],
            }],
            strict_stop: true,
            now_secs: 1_000,
        }),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "window_revision_id_bytes",
            limit: MAX_WINDOW_REVISION_ID_BYTES,
            observed: MAX_WINDOW_REVISION_ID_BYTES + 1,
        })
    );

    // 2. admit_endpoint_execution accepts exact MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT and
    //    rejects +1 before evaluating window memberships.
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
    let env = ExecutionEnvironment::PersistentHost;
    let ticket = camp.admit_endpoint_execution(&EndpointAdmissionRequest {
        tenant_id: tenant(),
        endpoint_id: "ep-1",
        idempotency_key: "idem-admit",
        endpoint_scopes: &exact_scopes,
        lease_epoch: 1,
        lease_revision: 1,
        lease_content_digest: default_content_digest(),
        endpoint_online: true,
        now_secs: 1_100,
        start_utc_secs: 1_100,
        max_duration_secs: 60,
        safe_stop_margin_secs: 30,
        window_registry: &reg,
        candidate_recovery_plan: &recovery,
        environment: &env,
        power_policy: &power_policy,
        power_state: &power_state,
        safety_input: &safety_input,
    })?;
    assert_eq!(ticket.window(), WindowInterval::new(1_000, 2_000)?);

    let mut over_scopes = exact_scopes;
    over_scopes.insert(format!(
        "scope:{MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT:03}"
    ));
    assert_eq!(
        camp.admit_endpoint_execution(&EndpointAdmissionRequest {
            tenant_id: tenant(),
            endpoint_id: "ep-1",
            idempotency_key: "idem-admit",
            endpoint_scopes: &over_scopes,
            lease_epoch: 1,
            lease_revision: 1,
            lease_content_digest: default_content_digest(),
            endpoint_online: true,
            now_secs: 1_100,
            start_utc_secs: 1_100,
            max_duration_secs: 60,
            safe_stop_margin_secs: 30,
            window_registry: &reg,
            candidate_recovery_plan: &recovery,
            environment: &env,
            power_policy: &power_policy,
            power_state: &power_state,
            safety_input: &safety_input,
        }),
        Err(PatchError::WindowRegistryBudgetExceeded {
            dimension: "scopes_per_endpoint",
            limit: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT,
            observed: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT + 1,
        })
    );
    Ok(())
}
