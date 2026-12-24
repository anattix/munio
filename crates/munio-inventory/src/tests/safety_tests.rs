use super::*;

#[test]
fn clinical_ot_device_safety_gate_and_fail_closed_assertions() -> TestResult {
    let now = 1_700_001_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(20)?;
    let owner = principal("chief-nurse@hospital.example")?;
    let other = principal("it-ops@hospital.example")?;
    let auth_other = auth_requester_principal(&t, other.clone())?;
    let monitor = principal("ha-monitor@hospital.example")?;
    let exec_gates_patch = valid_execution_gates(&t, &a1, &auth_other, "patch.apply", now)?;
    let exec_gates_observe = valid_execution_gates(&t, &a1, &auth_other, "inventory.observe", now)?;
    let exec_gates_reboot = valid_execution_gates(&t, &a1, &auth_other, "reboot.force", now)?;
    let resv_patch = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;
    let resv_reboot = valid_redundancy_reservation(&t, &a1, "reboot.force", now)?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "icu-ventilator-01".to_owned(),
        hostname: Some("icu-vent-01.hospital.example".to_owned()),
        aliases: vec![auth_alias("vent-cert-01", now - 1000, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now - 500,
    })?;

    // Unprofiled asset fails closed as Unknown for intrusive actions
    let unprofiled_intrusive = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::Agent,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        unprofiled_intrusive,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::UnknownClassification,
        }
    );
    // Unprofiled asset allows explicit passive observation when execution gates pass
    let unprofiled_passive = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "inventory.observe",
        intrusion: ActionIntrusion::PassiveObserve,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::PassiveNetwork,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: None,
        execution_gates: Some(&exec_gates_observe),
    })?;
    assert_eq!(unprofiled_passive, SafetyDecision::Allow);

    // Configure ClinicalLifeCritical profile requiring an additional biomedical-safety source
    let override_approver = principal("chief-biomed@hospital.example")?;
    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(override_approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    profile.required_additional_sources.insert(
        "biomed-interlock".to_owned(),
        additional_source_policy([monitor.clone()], [SafetyProperty::ServiceHealth]),
    );
    assert!(!profile.is_eligible_for_broad_campaign());
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([override_approver.clone()]),
        owner.clone(),
        now,
    )?;
    let init_req = profile_update_request(
        &store,
        profile.clone(),
        owner.clone(),
        now,
        Some(override_approver.clone()),
    )?;
    store.upsert_safety_profile(init_req)?;
    assert_eq!(store.get_safety_profile(&t, &a1)?, Some(profile.clone()));

    // ManagementPath round-trip
    for (raw, path) in [
        ("agent", ManagementPath::Agent),
        ("winrm", ManagementPath::WinRm),
        ("ssh", ManagementPath::Ssh),
        ("vendor-api", ManagementPath::VendorApi),
        ("passive-network", ManagementPath::PassiveNetwork),
        ("offline-bundle", ManagementPath::OfflineBundle),
    ] {
        assert_eq!(ManagementPath::parse(raw), Some(path));
        assert_eq!(path.to_string(), raw);
    }
    assert_eq!(ManagementPath::parse("telnet"), None);

    let make_override = || -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
        verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            override_id: next_override_ids().0,
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: other.clone(),
            approver: override_approver.clone(),
            issued_at_unix: now - 100,
            expires_at_unix: now + 300,
            reason: "scheduled ICU maintenance window".to_owned(),
        })
    };

    // Without override -> blocked as PassiveOnlyDefault
    let mut assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    assertions.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor.clone(),
        source_id: "biomed-interlock".to_owned(),
        observed_at_unix: now - 20,
        expires_at_unix: now + 300,
    })?);
    let no_override = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions,
        override_grant: None,
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        no_override,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PassiveOnlyRequiresOverride,
        }
    );

    // With valid narrow override and all safe verified assertions -> ALLOW
    let allowed = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions,
        override_grant: Some(make_override()?),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(allowed, SafetyDecision::Allow);

    // Vendor-excluded action is ALWAYS blocked even with override
    let excluded_override = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        override_id: next_override_ids().0,
        action_id: "reboot.force".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester: other.clone(),
        approver: override_approver.clone(),
        issued_at_unix: now - 100,
        expires_at_unix: now + 300,
        reason: "scheduled ICU maintenance window".to_owned(),
    })?;
    let vendor_blocked = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "reboot.force",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions,
        override_grant: Some(excluded_override),
        redundancy_reservation: Some(&resv_reboot),
        execution_gates: Some(&exec_gates_reboot),
    })?;
    assert_eq!(
        vendor_blocked,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::VendorPathExcluded,
        }
    );

    // Non-owner asserting ActiveUse=Safe cannot unlock active-use gate
    let mut non_owner_assertions = assertions.clone();
    let mut non_owner_first = non_owner_assertions[0].assertion().clone();
    non_owner_first.issuer = other.clone();
    non_owner_assertions[0] = verify_test_assertion(non_owner_first)?;
    let non_owner_res = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &non_owner_assertions,
        override_grant: Some(make_override()?),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        non_owner_res,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );

    // Any verified Unsafe assertion vetoes even when owner also asserted Safe
    let mut veto_assertions = assertions.clone();
    veto_assertions.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: monitor.clone(),
        source_id: "bedside-sensor".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 60,
    })?);
    let veto_res = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &veto_assertions,
        override_grant: Some(make_override()?),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        veto_res,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto,
        }
    );

    // Stale additional source fails closed
    let mut stale_additional = assertions.clone();
    if let Some(last) = stale_additional.last_mut() {
        let mut raw = last.assertion().clone();
        raw.observed_at_unix = now - 601;
        *last = verify_test_assertion(raw)?;
    }
    let stale_res = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &stale_additional,
        override_grant: Some(make_override()?),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        stale_res,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::AdditionalSourceUnverified,
        }
    );

    // Additional source reporting Unknown fails closed
    let mut unknown_additional = assertions.clone();
    if let Some(last) = unknown_additional.last_mut() {
        let mut raw = last.assertion().clone();
        raw.value = SafetyValue::Unknown;
        *last = verify_test_assertion(raw)?;
    }
    let unknown_add_res = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &unknown_additional,
        override_grant: Some(make_override()?),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        unknown_add_res,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );

    // Override with wrong path fails closed
    let wrong_path_override = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::Agent,
        requester: other.clone(),
        approver: override_approver,
        issued_at_unix: now - 100,
        expires_at_unix: now + 300,
        reason: "scheduled ICU maintenance window".to_owned(),
    })?;
    let bad_ov = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_other,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions,
        override_grant: Some(wrong_path_override),
        redundancy_reservation: Some(&resv_patch),
        execution_gates: Some(&exec_gates_patch),
    })?;
    assert_eq!(
        bad_ov,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch,
        }
    );

    // Profile validation error boundaries
    let mut bad_prof = profile.clone();
    bad_prof.tenant_id = TenantId::nil();
    assert_eq!(bad_prof.validate(), Err(InventoryError::NilTenant));
    bad_prof.tenant_id = t.clone();
    bad_prof.supported_paths.clear();
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::InvalidField {
            field: "safety_profile.supported_paths",
            ..
        })
    ));
    bad_prof = profile.clone();
    bad_prof.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS + 1;
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::InvalidField {
            field: "safety_profile.max_assertion_age_secs",
            ..
        })
    ));
    bad_prof = profile.clone();
    for i in 0..=MAX_PROFILE_ACTIONS {
        bad_prof
            .permitted_intrusive_actions
            .insert(format!("act.{i}"));
    }
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.permitted_intrusive_actions",
            ..
        })
    ));
    bad_prof = profile.clone();
    for i in 0..=MAX_PROFILE_ACTIONS {
        bad_prof.vendor_excluded_actions.insert(format!("excl.{i}"));
    }
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.vendor_excluded_actions",
            ..
        })
    ));
    bad_prof = profile.clone();
    for i in 0..=MAX_ADDITIONAL_SOURCES {
        bad_prof.required_additional_sources.insert(
            format!("src.{i}"),
            additional_source_policy([monitor.clone()], [SafetyProperty::ServiceHealth]),
        );
    }
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.required_additional_sources",
            ..
        })
    ));

    // Direct evaluate_profile_safety_with_assertions tenant/asset mismatch
    let t_b = tenant_b()?;
    let auth_other_tb = auth_requester_principal(&t_b, other)?;
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t_b,
                asset_id: &a1,
                requester: &auth_other_tb,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &[],
                override_grant: None,
                redundancy_reservation: Some(&resv_patch),
                execution_gates: Some(&exec_gates_patch),
            },
            &[],
            now,
        ),
        Err(InventoryError::TenantMismatch)
    );
    assert!(matches!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &asset_id(21)?,
                requester: &auth_other,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &[],
                override_grant: None,
                redundancy_reservation: Some(&resv_patch),
                execution_gates: Some(&exec_gates_patch),
            },
            &[],
            now,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_request.asset_id",
            ..
        })
    ));
    Ok(())
}

#[test]
fn safety_override_authorization_separation_of_duty_and_ttl_bounds() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xD1)?;
    let owner = principal("owner@hospital.example")?;
    let delegate = principal("delegate-approver@hospital.example")?;
    let requester = principal("engineer@hospital.example")?;
    let unauthorized = principal("random@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let now = 1_797_072_000u64;

    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(delegate.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    profile.validate()?;

    // Too many authorized_override_approvers fails validation
    let mut over_approvers = profile.clone();
    for i in 0..=MAX_AUTHORIZED_OVERRIDE_APPROVERS {
        over_approvers
            .authorized_override_approvers
            .insert(principal(&format!("approver-{i:02}@hospital.example"))?);
    }
    assert!(matches!(
        over_approvers.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.authorized_override_approvers",
            ..
        })
    ));

    let assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    let auth_owner = auth_requester_principal(&t, owner.clone())?;
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let gates_owner = valid_execution_gates(&t, &a1, &auth_owner, "patch.apply", now)?;
    let gates_req = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;

    // Self-approval (owner == requester) is rejected fail-closed
    let self_approved_raw = SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester: owner.clone(),
        approver: owner,
        issued_at_unix: now - 10,
        expires_at_unix: now + 600,
        reason: "Self-approval attempt".to_owned(),
    };
    let self_approved = verify_test_override(self_approved_raw.clone())?;
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_owner,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &assertions,
                override_grant: Some(self_approved),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates_owner),
            },
            &assertions,
            now,
        )?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch,
        }
    );

    // Unauthorized approver is rejected fail-closed
    let unauth_override = verify_test_override(SafetyOverride {
        override_id: next_override_ids().0,
        requester: requester.clone(),
        approver: unauthorized,
        ..self_approved_raw.clone()
    })?;
    assert!(!unauth_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions,
        now
    ));

    // Override TTL > MAX_OVERRIDE_TTL_SECS (24h) is rejected at verification boundary; exact 24h is allowed
    let accepting_verifier = test_verifier_context();
    assert!(matches!(
        VerifiedSafetyOverride::verify(
            SafetyOverride {
                override_id: next_override_ids().0,
                requester: requester.clone(),
                approver: delegate.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_OVERRIDE_TTL_SECS + 1,
                ..self_approved_raw.clone()
            },
            next_override_ids().1,
            &accepting_verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_override.expires_at_unix",
            ..
        })
    ));
    let exact_ttl_delegate_override = verify_test_override(SafetyOverride {
        override_id: next_override_ids().0,
        requester,
        approver: delegate,
        issued_at_unix: now,
        expires_at_unix: now + MAX_OVERRIDE_TTL_SECS,
        ..self_approved_raw
    })?;
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &assertions,
                override_grant: Some(exact_ttl_delegate_override),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates_req),
            },
            &assertions,
            now,
        )?,
        SafetyDecision::Allow
    );
    Ok(())
}

#[test]
fn safety_issuer_authorization_fail_closed_vetoes_and_additional_source_binding() -> TestResult {
    let t = tenant_a()?;
    let a = asset_id(0x51)?;
    let owner = principal("owner@hospital.example")?;
    let requester = principal("engineer@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let rogue = principal("rogue@hospital.example")?;
    let bms = principal("bms-sensor@hospital.example")?;
    let now = 1_797_075_000u64;

    let override_approver = principal("clinical-director@hospital.example")?;
    let mut profile = sample_profile(
        t.clone(),
        a.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(override_approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    profile.required_additional_sources.insert(
        "bms-interlock".to_owned(),
        additional_source_policy([bms.clone()], [SafetyProperty::ServiceHealth]),
    );
    profile.validate()?;

    // Reject empty authorized issuer set or empty permitted property set for required_additional_sources
    let mut bad_prof = profile.clone();
    bad_prof.required_additional_sources.insert(
        "empty-src".to_owned(),
        additional_source_policy([], [SafetyProperty::ServiceHealth]),
    );
    assert!(matches!(
        bad_prof.validate(),
        Err(InventoryError::InvalidField {
            field: "safety_profile.required_additional_sources",
            ..
        })
    ));
    let mut bad_props_prof = profile.clone();
    bad_props_prof.required_additional_sources.insert(
        "empty-props-src".to_owned(),
        additional_source_policy([bms.clone()], []),
    );
    assert!(matches!(
        bad_props_prof.validate(),
        Err(InventoryError::InvalidField {
            field: "safety_profile.required_additional_sources",
            detail: "each required additional source must declare at least one permitted property",
        })
    ));
    // Reject exceeding MAX_AUTHORIZED_ASSERTION_ISSUERS
    let mut over_issuers = profile.clone();
    for i in 0..=MAX_AUTHORIZED_ASSERTION_ISSUERS {
        over_issuers
            .authorized_service_health_issuers
            .insert(principal(&format!("health-{i:02}@hospital.example"))?);
    }
    assert!(matches!(
        over_issuers.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.authorized_service_health_issuers",
            ..
        })
    ));

    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let gates = valid_execution_gates(&t, &a, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a, "patch.apply", now)?;
    let make_ov = || -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
        verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            override_id: next_override_ids().0,
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: override_approver.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 600,
            reason: "Authorized clinical maintenance window".to_owned(),
        })
    };

    let mut assertions = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: bms.clone(),
        source_id: "bms-interlock".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 300,
    })?);

    let eval = |prof: &DeviceSafetyProfile,
                list: &[VerifiedSafetyAssertion],
                req: &AuthenticatedRequester|
     -> Result<SafetyDecision, Box<dyn std::error::Error>> {
        Ok(evaluate_profile_safety_with_assertions(
            prof,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a,
                requester: req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: list,
                override_grant: Some(make_ov()?),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            },
            list,
            now,
        )?)
    };

    // All authorized issuers + clean assertions -> Allow
    assert_eq!(
        eval(&profile, &assertions, &auth_req)?,
        SafetyDecision::Allow
    );

    // Rogue issuer for ServiceHealth cannot satisfy ServiceHealth
    let mut rogue_health = assertions.clone();
    let mut rh_raw = rogue_health[2].assertion().clone();
    rh_raw.issuer = rogue.clone();
    rogue_health[2] = verify_test_assertion(rh_raw)?;
    assert_eq!(
        eval(&profile, &rogue_health, &auth_req)?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );

    // Rogue issuer for Redundancy cannot satisfy Redundancy
    let mut rogue_redundancy = assertions.clone();
    let mut rr_raw = rogue_redundancy[3].assertion().clone();
    rr_raw.issuer = rogue.clone();
    rogue_redundancy[3] = verify_test_assertion(rr_raw)?;
    assert_eq!(
        eval(&profile, &rogue_redundancy, &auth_req)?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );

    // Rogue issuer for required additional source cannot satisfy bms-interlock
    let mut rogue_bms = assertions.clone();
    let mut rb_raw = rogue_bms[4].assertion().clone();
    rb_raw.issuer = rogue;
    rogue_bms[4] = verify_test_assertion(rb_raw)?;
    assert_eq!(
        eval(&profile, &rogue_bms, &auth_req)?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::AdditionalSourceUnverified,
        }
    );

    // Requester self-attesting ServiceHealth is rejected by separation of duty even if listed
    let mut self_prof = profile.clone();
    self_prof
        .authorized_service_health_issuers
        .insert(requester.clone());
    let mut self_attested = assertions.clone();
    let mut sa_raw = self_attested[2].assertion().clone();
    sa_raw.issuer = requester.clone();
    self_attested[2] = verify_test_assertion(sa_raw)?;
    assert_eq!(
        eval(&self_prof, &self_attested, &auth_req)?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );

    // Fail-closed veto: an authorized Unsafe assertion overrides a concurrent Safe assertion
    let mut veto_unsafe = assertions.clone();
    veto_unsafe.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "ehr-veto".to_owned(),
        observed_at_unix: now - 1,
        expires_at_unix: now + 300,
    })?);
    assert_eq!(
        eval(&profile, &veto_unsafe, &auth_req)?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ActiveUseVeto,
        }
    );

    // Fail-closed veto: an authorized Unknown assertion overrides a concurrent Safe assertion
    let mut veto_unknown = assertions;
    veto_unknown.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Unknown,
        issuer: bms,
        source_id: "bms-interlock".to_owned(),
        observed_at_unix: now - 1,
        expires_at_unix: now + 300,
    })?);
    assert_eq!(
        eval(&profile, &veto_unknown, &auth_req)?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );
    Ok(())
}

#[test]
fn lifecycle_evidence_guard_rejects_quarantined_and_inactive_assets() -> TestResult {
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let sig = test_evidence_signature()?;
    let ev_verifier = accepting_evidence_verifier();
    let snap_auth = test_verifier_context();

    // Evidence attribution & OCSF projection reject Quarantined and Inactive lifecycle states
    let a_ev = asset_id(0x91)?;
    let (_clock, mut store) = clocked_store(1_797_000_100);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_ev.clone(),
        display_name: "ward-ev-01".to_owned(),
        hostname: Some("ward-ev-01.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ev-01", 1_797_000_000, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 1_797_000_100,
    })?;
    let active_asset = store
        .get_asset_view(&t, &a_ev)?
        .ok_or("expected active asset for evidence guard test")?;
    let raw_snap = sample_snapshot(
        t.clone(),
        a_ev.clone(),
        "snap-lifecycle-guard",
        "2026-12-12T10:00:00Z",
        1_797_069_600,
        "linux",
        vec![sample_software("openssl")],
    )?;
    let auth_snap = AuthenticatedSnapshot::authenticate_at(
        raw_snap,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-session-01".to_owned(),
        },
        &snap_auth,
        1_797_069_600,
    )?;

    // Active asset succeeds for both public entry points
    let _ =
        build_inventory_evidence_record(&active_asset, &auth_snap, AuthoritySource::Server, &sig)?;
    let _ = project_snapshot_to_ocsf(
        &active_asset,
        &auth_snap,
        AuthoritySource::Server,
        &sig,
        &ev_verifier,
    )?;

    // Quarantined asset fails closed with AssetQuarantined on both public entry points
    let mut quarantined_raw = active_asset.asset().clone();
    quarantined_raw.lifecycle_state = AssetLifecycleState::Quarantined;
    let quarantined_asset = StoredAssetView::from_stored(quarantined_raw);
    assert_eq!(
        build_inventory_evidence_record(
            &quarantined_asset,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
        ),
        Err(InventoryError::AssetQuarantined(a_ev.to_string()))
    );
    assert_eq!(
        project_snapshot_to_ocsf(
            &quarantined_asset,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
            &ev_verifier,
        ),
        Err(InventoryError::AssetQuarantined(a_ev.to_string()))
    );

    // Retired, Cloned, and Reimaged assets fail closed with AssetInactive on both entry points
    for inactive_state in [
        AssetLifecycleState::Retired,
        AssetLifecycleState::Cloned,
        AssetLifecycleState::Reimaged,
    ] {
        let mut inactive_raw = active_asset.asset().clone();
        inactive_raw.lifecycle_state = inactive_state;
        let inactive_asset = StoredAssetView::from_stored(inactive_raw);
        assert_eq!(
            build_inventory_evidence_record(
                &inactive_asset,
                &auth_snap,
                AuthoritySource::Server,
                &sig,
            ),
            Err(InventoryError::AssetInactive(a_ev.to_string()))
        );
        assert_eq!(
            project_snapshot_to_ocsf(
                &inactive_asset,
                &auth_snap,
                AuthoritySource::Server,
                &sig,
                &ev_verifier,
            ),
            Err(InventoryError::AssetInactive(a_ev.to_string()))
        );
    }
    Ok(())
}

#[test]
fn out_of_order_identity_observations_never_regress_state() -> TestResult {
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let snap_auth = test_verifier_context();
    let (clock, mut store) = clocked_store(1_797_000_100);

    // Out-of-order identity observations never regress timestamps or overwrite newer state
    let a_ooo = asset_id(0x92)?;
    let ooo_base = 1_797_000_000u64;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_ooo.clone(),
        display_name: "newer-name-2000".to_owned(),
        hostname: Some("newer-2000.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: ooo_base + 50,
    })?;
    // Delayed observation at ooo_base + 10 MUST NOT replace display_name, hostname, or timestamps
    let delayed_outcome = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x93)?,
        display_name: "stale-name-1000".to_owned(),
        hostname: Some("stale-1000.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: ooo_base + 10,
    })?;
    assert_eq!(
        delayed_outcome,
        CorrelationOutcome::MatchedExisting {
            asset_id: a_ooo.clone(),
        }
    );
    let after_delayed = store
        .get_asset(&t, &a_ooo)?
        .ok_or("expected asset after delayed observation")?;
    assert_eq!(after_delayed.display_name, "newer-name-2000");
    assert_eq!(
        after_delayed.hostname.as_deref(),
        Some("newer-2000.hospital.example")
    );
    assert_eq!(after_delayed.updated_at_unix, ooo_base + 50);
    assert_eq!(after_delayed.last_seen_unix, Some(ooo_base + 50));

    // Equal-timestamp observation at ooo_base + 50 updates name/hostname (exact >= boundary)
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x94)?,
        display_name: "same-ts-name-2000".to_owned(),
        hostname: Some("same-ts-2000.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: ooo_base + 50,
    })?;
    let after_equal = store
        .get_asset(&t, &a_ooo)?
        .ok_or("expected asset after equal-ts observation")?;
    assert_eq!(after_equal.display_name, "same-ts-name-2000");
    assert_eq!(
        after_equal.hostname.as_deref(),
        Some("same-ts-2000.hospital.example")
    );
    assert_eq!(after_equal.updated_at_unix, ooo_base + 50);
    assert_eq!(after_equal.last_seen_unix, Some(ooo_base + 50));

    // Newer observation at ooo_base + 80 updates name/hostname and advances timestamps
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x95)?,
        display_name: "fresh-name-2500".to_owned(),
        hostname: Some("fresh-2500.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: ooo_base + 80,
    })?;
    let after_newer = store
        .get_asset(&t, &a_ooo)?
        .ok_or("expected asset after newer observation")?;
    assert_eq!(after_newer.display_name, "fresh-name-2500");
    assert_eq!(
        after_newer.hostname.as_deref(),
        Some("fresh-2500.hospital.example")
    );
    assert_eq!(after_newer.updated_at_unix, ooo_base + 80);
    assert_eq!(after_newer.last_seen_unix, Some(ooo_base + 80));

    // Recent full snapshot at 2026-12-12T10:00:00Z (1_797_069_600) followed by older identity
    // observation at 1_797_069_000 retains full snapshot freshness and newer name/hostname
    let ooo_snap = AuthenticatedSnapshot::authenticate_at(
        sample_snapshot(
            t.clone(),
            a_ooo.clone(),
            "snap-ooo-fresh",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl")],
        )?,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-session-01".to_owned(),
        },
        &snap_auth,
        1_797_069_650,
    )?;
    clock.set(1_797_069_650);
    store.ingest_snapshot(ooo_snap)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x96)?,
        display_name: "older-than-snapshot".to_owned(),
        hostname: Some("older-than-snapshot.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: 1_797_069_000,
    })?;
    let after_snap_and_old_obs = store
        .get_asset(&t, &a_ooo)?
        .ok_or("expected asset after snapshot + older observation")?;
    assert_eq!(after_snap_and_old_obs.display_name, "fresh-name-2500");
    assert_eq!(
        after_snap_and_old_obs.hostname.as_deref(),
        Some("fresh-2500.hospital.example")
    );
    assert_eq!(after_snap_and_old_obs.updated_at_unix, 1_797_069_600);
    assert_eq!(after_snap_and_old_obs.last_seen_unix, Some(1_797_069_600));
    assert_eq!(
        after_snap_and_old_obs.last_full_inventory_unix,
        Some(1_797_069_600)
    );
    assert_eq!(
        evaluate_freshness(
            after_snap_and_old_obs.last_seen_unix,
            after_snap_and_old_obs.last_full_inventory_unix,
            1_797_069_700,
            300,
        ),
        FreshnessState::Fresh
    );
    Ok(())
}

#[test]
fn verified_safety_assertion_and_override_enforce_verifier_ports() -> TestResult {
    let t = tenant_a()?;
    let owner = principal("owner@hospital.example")?;
    let approver = principal("director@hospital.example")?;
    let requester = principal("engineer@hospital.example")?;
    let a_ev = asset_id(0x91)?;

    // VerifiedSafetyAssertion & VerifiedSafetyOverride verifier port enforcement
    let now = 1_797_080_000u64;
    let accepting = test_verifier_context();
    let rejecting = fail_closed_verifiers();
    let valid_assertion_raw = SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_ev.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    };
    // Reject invalid auth_evidence_ref, nil tenant, invalid source_id, and verifier denial
    assert!(matches!(
        VerifiedSafetyAssertion::verify(valid_assertion_raw.clone(), "BAD REF!", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_assertion.auth_evidence_ref",
            ..
        })
    ));
    let mut nil_tenant_assertion = valid_assertion_raw.clone();
    nil_tenant_assertion.tenant_id = TenantId::nil();
    assert_eq!(
        VerifiedSafetyAssertion::verify(nil_tenant_assertion, "sig-verify-test", &accepting),
        Err(InventoryError::NilTenant)
    );
    let mut bad_source_assertion = valid_assertion_raw.clone();
    bad_source_assertion.source_id = "BAD SOURCE".to_owned();
    assert!(matches!(
        VerifiedSafetyAssertion::verify(bad_source_assertion, "sig-verify-test", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_assertion.source_id",
            ..
        })
    ));
    assert_eq!(
        VerifiedSafetyAssertion::verify(valid_assertion_raw.clone(), "sig-verify-test", &rejecting),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let verified_assertion =
        VerifiedSafetyAssertion::verify(valid_assertion_raw, "sig-verify-test", &accepting)?;
    assert_eq!(verified_assertion.auth_evidence_ref(), "sig-verify-test");

    let valid_override_raw = SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a_ev.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester: requester.clone(),
        approver: approver.clone(),
        issued_at_unix: now - 10,
        expires_at_unix: now + 300,
        reason: "Independent clinical director approval".to_owned(),
    };
    assert!(matches!(
        VerifiedSafetyOverride::verify(valid_override_raw.clone(), "BAD REF!", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_override.auth_evidence_ref",
            ..
        })
    ));
    let mut nil_tenant_ov = valid_override_raw.clone();
    nil_tenant_ov.tenant_id = TenantId::nil();
    assert_eq!(
        VerifiedSafetyOverride::verify(nil_tenant_ov, "sig-verify-test", &accepting),
        Err(InventoryError::NilTenant)
    );
    let mut bad_id_ov = valid_override_raw.clone();
    bad_id_ov.override_id = "BAD ID!".to_owned();
    assert!(matches!(
        VerifiedSafetyOverride::verify(bad_id_ov, "sig-verify-test", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_override.override_id",
            ..
        })
    ));
    let mut bad_action_ov = valid_override_raw.clone();
    bad_action_ov.action_id = "BAD ACTION".to_owned();
    assert!(matches!(
        VerifiedSafetyOverride::verify(bad_action_ov, "sig-verify-test", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_override.action_id",
            ..
        })
    ));
    let mut blank_reason_ov = valid_override_raw.clone();
    blank_reason_ov.reason = "   ".to_owned();
    assert!(matches!(
        VerifiedSafetyOverride::verify(blank_reason_ov, "sig-verify-test", &accepting),
        Err(InventoryError::InvalidField {
            field: "safety_override.reason",
            ..
        })
    ));
    assert_eq!(
        VerifiedSafetyOverride::verify(valid_override_raw.clone(), "sig-verify-test", &rejecting),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let verified_override =
        VerifiedSafetyOverride::verify(valid_override_raw, "sig-verify-test", &accepting)?;
    assert_eq!(verified_override.auth_evidence_ref(), "sig-verify-test");
    Ok(())
}

#[test]
fn override_approver_separation_from_clinical_safe_issuers() -> TestResult {
    let t = tenant_a()?;
    let owner = principal("owner@hospital.example")?;
    let approver = principal("director@hospital.example")?;
    let requester = principal("engineer@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let a_ev = asset_id(0x91)?;
    let now = 1_797_080_000u64;

    // Separation between override approver and ActiveUse / PatientInCare Safe issuers
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let gates = valid_execution_gates(&t, &a_ev, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a_ev, "patch.apply", now)?;
    let mut profile = sample_profile(
        t.clone(),
        a_ev.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let assertions = full_safe_assertions(&t, &a_ev, &owner, &monitor, now)?;

    // Owner both attesting ActiveUse/PatientInCare Safe AND approving override is REJECTED
    let make_owner_override = || -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
        verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a_ev.clone(),
            override_id: next_override_ids().0,
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: owner.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 300,
            reason: "Owner attempting combined attestation and override".to_owned(),
        })
    };
    let owner_override = make_owner_override()?;
    assert!(!owner_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions,
        now,
    ));
    // Only ActiveUse=Safe by owner still rejects owner as override approver
    assert!(!owner_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions[0..1],
        now,
    ));
    // Only PatientInCare=Safe by owner still rejects owner as override approver
    assert!(!owner_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions[1..2],
        now,
    ));
    // Direct evaluation blocks with OverrideScopeMismatch when owner approves override
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_ev,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &assertions,
                override_grant: Some(owner_override),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            },
            &assertions,
            now,
        )?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch,
        }
    );

    // Single-property separation: even when only ActiveUse=Safe OR only PatientInCare=Safe is
    // attested by `owner`, `evaluate_profile_safety_with_assertions` must still block with OverrideScopeMismatch
    // (and never fall through to SafetyPropertyUnknown).
    for partial_assertions in [&assertions[0..1], &assertions[1..2]] {
        assert_eq!(
            evaluate_profile_safety_with_assertions(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_ev,
                    requester: &auth_req,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: partial_assertions,
                    override_grant: Some(make_owner_override()?),
                    redundancy_reservation: Some(&resv),
                    execution_gates: Some(&gates),
                },
                partial_assertions,
                now,
            )?,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );
    }

    // Independent approver (distinct from requester and ActiveUse/PatientInCare issuer) ALLOWS
    let verified_override = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a_ev.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester: requester.clone(),
        approver: approver.clone(),
        issued_at_unix: now - 10,
        expires_at_unix: now + 300,
        reason: "Independent director emergency approval".to_owned(),
    })?;
    assert!(verified_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions,
        now,
    ));
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_ev,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &assertions,
                override_grant: Some(verified_override),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            },
            &assertions,
            now,
        )?,
        SafetyDecision::Allow
    );

    // Approver may still be ServiceHealth/Redundancy monitor (only ActiveUse/PatientInCare
    // issuers are separated from override approval)
    profile
        .authorized_override_approvers
        .insert(monitor.clone());
    let monitor_override = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a_ev.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester,
        approver: monitor,
        issued_at_unix: now - 10,
        expires_at_unix: now + 300,
        reason: "Monitor approving override separate from clinical owner".to_owned(),
    })?;
    assert!(monitor_override.is_valid_for(
        &profile,
        &auth_req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions,
        now,
    ));
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_ev,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &assertions,
                override_grant: Some(monitor_override),
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            },
            &assertions,
            now,
        )?,
        SafetyDecision::Allow
    );

    Ok(())
}

#[test]
fn safety_profile_upsert_enforces_attribution_adjudication_and_audit_trail() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xDE)?;
    let a2 = asset_id(0xDF)?;
    let actor = principal("ops-admin@hospital.example")?;
    let approver = principal("clinical-safety-officer@hospital.example")?;
    let owner_1 = principal("owner-one@hospital.example")?;
    let owner_2 = principal("owner-two@hospital.example")?;
    let override_approver = principal("override-approver@hospital.example")?;
    let now = 1_700_005_000u64;
    let (clock, mut store) = clocked_store(now);

    for (id, cert) in [(&a1, "cert-sp-1"), (&a2, "cert-sp-2")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: "Safety Profile Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias(cert, now - 100, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now - 50,
        })?;
    }

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone()]),
        actor.clone(),
        now,
    )?;
    let std_profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner_1.clone(),
    );

    // Blank reason rejected
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: std_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "   ".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &std_profile,
                actor.clone(),
                approver.clone(),
                "approved",
                now,
            )?),
        }),
        Err(InventoryError::InvalidField {
            field: "safety_profile_update.reason",
            ..
        })
    ));

    // Initial transition from implicit Unknown (passive-only) -> Standard requires independent adjudication
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: std_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "initial standard classification".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Self-adjudication rejected at verification boundary AND at store level even if actor is a tenant safety authority
    rotate_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone(), actor.clone()]),
        actor.clone(),
        approver.clone(),
        now,
    )?;
    assert!(matches!(
        verify_profile_adjudication(
            &store,
            &std_profile,
            actor.clone(),
            actor.clone(),
            "self ok",
            now,
        ),
        Err(err) if err.to_string().contains("must differ")
    ));
    let other_requester_adj = verify_profile_adjudication(
        &store,
        &std_profile,
        approver.clone(),
        actor.clone(),
        "approved for different requester",
        now,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: std_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "self approved via mismatched requester".to_owned(),
            adjudication: Some(other_requester_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    rotate_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone()]),
        actor.clone(),
        approver.clone(),
        now,
    )?;

    // Blank adjudication justification rejected during cryptographic adjudication verification
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                approval_id: "adj-blank-just".to_owned(),
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: std_profile.canonical_digest()?,
                requested_by: actor.clone(),
                approver: approver.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "   ".to_owned(),
            },
            "safety-adjudication-sig-test",
            &TEST_VERIFIER_CONTEXT,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_profile_adjudication.justification",
            ..
        })
    ));

    // Independent adjudication succeeds and records history + SafetyProfileChanged event
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: std_profile.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "verified standard workstation".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &std_profile,
            actor.clone(),
            approver.clone(),
            "verified non-clinical workstation",
            now,
        )?),
    })?;
    let hist = store.identity_history(&t, &a1)?;
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[1].action, IdentityHistoryAction::SafetyProfileUpdated);
    assert_eq!(hist[1].actor, actor);
    assert!(
        hist[1]
            .detail
            .contains("clinical-safety-officer@hospital.example")
    );
    let events = store.drain_outbox(&t)?;
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::SafetyProfileChanged)
    );

    // Expanding supported management paths (adding Ssh) expands intrusive surface -> requires adjudication
    clock.set(now + 5);
    let mut tweaked = std_profile;
    tweaked.supported_paths.insert(ManagementPath::Ssh);
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: tweaked.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 5,
            reason: "enable ssh management path without approval".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: tweaked.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 5,
        reason: "enable ssh management path".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &tweaked,
            actor.clone(),
            approver.clone(),
            "approved ssh management path",
            now + 5,
        )?),
    })?;

    // Strictly tightening (removing Ssh management path) succeeds without adjudication
    clock.set(now + 7);
    let mut narrowed = tweaked;
    narrowed.supported_paths.remove(&ManagementPath::Ssh);
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: narrowed.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 7,
        reason: "disable ssh management path".to_owned(),
        adjudication: None,
    })?;

    // Changing accountable_owner requires independent adjudication
    clock.set(now + 10);
    let mut changed_owner = narrowed;
    changed_owner.accountable_owner = owner_2;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: changed_owner.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 10,
            reason: "transfer ownership".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: changed_owner.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 10,
        reason: "transfer ownership".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &changed_owner,
            actor.clone(),
            approver.clone(),
            "department handover",
            now + 10,
        )?),
    })?;

    // Changing authorized_override_approvers requires independent adjudication
    clock.set(now + 15);
    let mut changed_approvers = changed_owner;
    changed_approvers
        .authorized_override_approvers
        .insert(override_approver);
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: changed_approvers.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "add override approver".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: changed_approvers.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 15,
        reason: "add override approver".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &changed_approvers,
            actor.clone(),
            approver.clone(),
            "approved delegate",
            now + 15,
        )?),
    })?;

    // Tightening (Standard -> ClinicalLifeCritical) succeeds without adjudication
    clock.set(now + 20);
    let mut tightened = changed_approvers;
    tightened.criticality = DeviceCriticality::ClinicalLifeCritical;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: tightened.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 20,
        reason: "reclassified to clinical life critical".to_owned(),
        adjudication: None,
    })?;

    // Downgrading out of ClinicalLifeCritical requires independent adjudication
    clock.set(now + 25);
    let mut downgraded = tightened;
    downgraded.criticality = DeviceCriticality::BusinessCritical;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: downgraded.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 25,
            reason: "downgrade criticality".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: downgraded.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 25,
        reason: "downgrade criticality".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &downgraded,
            actor.clone(),
            approver.clone(),
            "clinical unit decommissioned",
            now + 25,
        )?),
    })?;

    // Initial classification (None -> ClinicalLifeCritical) also requires tenant safety authority
    // adjudication so no actor can unilaterally appoint owner/approvers/permitted actions.
    clock.set(now + 30);
    let clin_a2 = sample_profile(
        t.clone(),
        a2.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner_1,
    );
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: clin_a2.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 30,
            reason: "unadjudicated initial clinical classification".to_owned(),
            adjudication: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: clin_a2.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 30,
        reason: "initial clinical classification".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &clin_a2,
            actor.clone(),
            approver.clone(),
            "initial clinical onboarding",
            now + 30,
        )?),
    })?;

    // History capacity exhaustion fails closed BEFORE mutating the stored profile
    // (a2 already has 2 history entries: Created + initial SafetyProfileUpdated)
    let mut path_toggle = clin_a2;
    for i in 2..MAX_HISTORY_PER_ASSET {
        let step = u64::try_from(i)?;
        let ts = now + 30 + step;
        clock.set(ts);
        let needs_adj = if i % 2 == 0 {
            path_toggle.supported_paths.insert(ManagementPath::Ssh);
            true
        } else {
            path_toggle.supported_paths.remove(&ManagementPath::Ssh);
            false
        };
        let adjudication = if needs_adj {
            Some(verify_profile_adjudication(
                &store,
                &path_toggle,
                actor.clone(),
                approver.clone(),
                "temporary ssh maintenance path",
                ts,
            )?)
        } else {
            None
        };
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: path_toggle.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: ts,
            reason: "path maintenance".to_owned(),
            adjudication,
        })?;
    }
    // Ring-buffer identity history prevents safety-profile updates from ever being bricked
    // when an asset reaches MAX_HISTORY_PER_ASSET.
    assert_eq!(
        store.identity_history(&t, &a2)?.len(),
        MAX_HISTORY_PER_ASSET
    );
    assert_eq!(store.identity_history_evicted_floor(&t, &a2)?, None);
    let first_a2_hist_seq = store.identity_history(&t, &a2)?[0].event_seq;
    clock.set(now + 1_000);
    let mut wrapped_profile = path_toggle;
    wrapped_profile.criticality = DeviceCriticality::Standard;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: wrapped_profile.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 1_000,
        reason: "history ring-buffer safety transition".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &wrapped_profile,
            actor,
            approver,
            "approved safety transition at ring-buffer cap",
            now + 1_000,
        )?),
    })?;
    assert_eq!(
        store.identity_history(&t, &a2)?.len(),
        MAX_HISTORY_PER_ASSET
    );
    assert_eq!(
        store.identity_history_evicted_floor(&t, &a2)?,
        Some(first_a2_hist_seq)
    );
    assert_eq!(store.get_safety_profile(&t, &a2)?, Some(wrapped_profile));
    Ok(())
}

#[test]
fn exhaustive_profile_safety_matrix_enforces_intrusive_invariants() -> TestResult {
    let t = tenant_a()?;
    let a_id = asset_id(0xE0)?;
    let owner = principal("owner@hospital.example")?;
    let requester = principal("ops@hospital.example")?;
    let approver = principal("approver@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let now = 1_700_010_000u64;

    let all_criticalities = [
        DeviceCriticality::Unknown,
        DeviceCriticality::Standard,
        DeviceCriticality::BusinessCritical,
        DeviceCriticality::ClinicalSupport,
        DeviceCriticality::ClinicalLifeCritical,
        DeviceCriticality::OtControl,
        DeviceCriticality::VendorManaged,
    ];

    for criticality in all_criticalities {
        let mut profile = sample_profile(t.clone(), a_id.clone(), criticality, owner.clone());
        profile
            .authorized_override_approvers
            .insert(approver.clone());
        profile
            .authorized_service_health_issuers
            .insert(monitor.clone());
        profile
            .authorized_redundancy_issuers
            .insert(monitor.clone());

        let auth_req = auth_requester_principal(&t, requester.clone())?;
        let gates_patch = valid_execution_gates(&t, &a_id, &auth_req, "patch.apply", now)?;
        let gates_obs = valid_execution_gates(&t, &a_id, &auth_req, "inventory.observe", now)?;
        let resv_patch = valid_redundancy_reservation(&t, &a_id, "patch.apply", now)?;
        let full_assertions = full_safe_assertions(&t, &a_id, &owner, &monitor, now)?;
        let make_valid_override =
            || -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
                verify_test_override(SafetyOverride {
                    tenant_id: t.clone(),
                    asset_id: a_id.clone(),
                    override_id: next_override_ids().0,
                    action_id: "patch.apply".to_owned(),
                    management_path: ManagementPath::VendorApi,
                    requester: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now - 10,
                    expires_at_unix: now + 300,
                    reason: "matrix verification".to_owned(),
                })
            };

        // Passive-only classes must ALWAYS block intrusive actions without an override
        let without_override = evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_id,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &full_assertions,
                override_grant: None,
                redundancy_reservation: Some(&resv_patch),
                execution_gates: Some(&gates_patch),
            },
            &full_assertions,
            now,
        )?;
        if criticality.is_passive_only_default() {
            assert!(matches!(without_override, SafetyDecision::Blocked { .. }));
        } else {
            assert_eq!(without_override, SafetyDecision::Allow);
        }

        // Unknown must NEVER allow intrusive actions even with a valid override + full assertions
        let with_override = evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_id,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::VendorApi,
                assertions: &full_assertions,
                override_grant: Some(make_valid_override()?),
                redundancy_reservation: Some(&resv_patch),
                execution_gates: Some(&gates_patch),
            },
            &full_assertions,
            now,
        )?;
        if criticality == DeviceCriticality::Unknown {
            assert_eq!(
                with_override,
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::UnknownClassification,
                }
            );
        } else {
            assert_eq!(with_override, SafetyDecision::Allow);
        }

        // Broad campaign targeting must be blocked for every clinical/OT/unknown class
        let broad = evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_id,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::BroadScope,
                management_path: ManagementPath::VendorApi,
                assertions: &full_assertions,
                override_grant: Some(make_valid_override()?),
                redundancy_reservation: Some(&resv_patch),
                execution_gates: Some(&gates_patch),
            },
            &full_assertions,
            now,
        )?;
        if !profile.is_eligible_for_broad_campaign() {
            assert!(matches!(broad, SafetyDecision::Blocked { .. }));
        }

        // Passive observation is always allowed when execution gates are satisfied
        let passive = evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a_id,
                requester: &auth_req,
                action_id: "inventory.observe",
                intrusion: ActionIntrusion::PassiveObserve,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::PassiveNetwork,
                assertions: &[],
                override_grant: None,
                redundancy_reservation: None,
                execution_gates: Some(&gates_obs),
            },
            &[],
            now,
        )?;
        assert_eq!(passive, SafetyDecision::Allow);
    }
    Ok(())
}

#[test]
fn verified_safety_profile_adjudication_and_tenant_authorities_enforced() -> TestResult {
    assert!(!DOMAIN_SAFETY_PROFILE_SHA256.is_empty());
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let t_cap = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
    let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let a1 = asset_id(0xF1)?;
    let a2 = asset_id(0xF2)?;
    let actor = principal("ops-admin@hospital.example")?;
    let board_member = principal("safety-board@hospital.example")?;
    let owner = principal("clinical-owner@hospital.example")?;
    let delegate = principal("clinical-delegate@hospital.example")?;
    let outsider = principal("outsider@hospital.example")?;
    let monitor_a = principal("monitor-a@hospital.example")?;
    let monitor_b = principal("monitor-b@hospital.example")?;
    let now = 1_700_030_000u64;
    let (clock, mut store) = clocked_store(now);

    // Tenant safety authorities validation & bounds
    assert_eq!(store.tenant_safety_authorities(&t)?, BTreeSet::new());
    let root = platform_root_authority()?;
    let board_set = BTreeSet::from([board_member.clone()]);
    let nil_adj = verify_authority_adjudication(
        &store,
        &t_cap,
        &board_set,
        actor.clone(),
        root.clone(),
        "platform bootstrap validation check",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: nil_t.clone(),
            authorities: board_set.clone(),
            actor: auth_requester_principal(&t_cap, actor.clone())?,
            occurred_at_unix: now,
            reason: "nil tenant".to_owned(),
            adjudication: nil_adj,
        }),
        Err(InventoryError::NilTenant)
    ));
    assert!(matches!(
        store.tenant_safety_authorities(&nil_t),
        Err(InventoryError::NilTenant)
    ));
    // Updating authorities on an unprovisioned tenant fails closed with TenantNotFound
    let unprov_adj = verify_authority_adjudication(
        &store,
        &t_cap,
        &board_set,
        actor.clone(),
        root.clone(),
        "platform bootstrap validation check",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_cap.clone(),
            authorities: board_set.clone(),
            actor: auth_requester_principal(&t_cap, actor.clone())?,
            occurred_at_unix: now,
            reason: "unprovisioned tenant".to_owned(),
            adjudication: unprov_adj,
        }),
        Err(InventoryError::TenantNotFound(_))
    ));
    store.provision_tenant(&t_cap)?;
    // Empty authority set is rejected fail-closed
    let empty_adj = verify_authority_adjudication(
        &store,
        &t_cap,
        &board_set,
        actor.clone(),
        root.clone(),
        "platform bootstrap validation check",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_cap.clone(),
            authorities: BTreeSet::new(),
            actor: auth_requester_principal(&t_cap, actor.clone())?,
            occurred_at_unix: now,
            reason: "empty authorities".to_owned(),
            adjudication: empty_adj,
        }),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authorities.authorities",
            ..
        })
    ));

    let mut max_authorities = BTreeSet::new();
    for i in 0..MAX_TENANT_SAFETY_AUTHORITIES {
        max_authorities.insert(principal(&format!("authority-{i:03}@hospital.example"))?);
    }
    // Exact ceiling succeeds cleanly on bootstrap
    bootstrap_authorities(
        &mut store,
        &t_cap,
        max_authorities.clone(),
        actor.clone(),
        now,
    )?;
    assert_eq!(
        store.tenant_safety_authorities(&t_cap)?.len(),
        MAX_TENANT_SAFETY_AUTHORITIES
    );
    // Exceeding ceiling by 1 fails closed
    let mut too_many_authorities = max_authorities;
    too_many_authorities.insert(principal("authority-overflow@hospital.example")?);
    let overflow_adj = verify_authority_adjudication(
        &store,
        &t_cap,
        &board_set,
        actor.clone(),
        root.clone(),
        "platform bootstrap validation check",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_cap.clone(),
            authorities: too_many_authorities,
            actor: auth_requester_principal(&t_cap, actor.clone())?,
            occurred_at_unix: now,
            reason: "overflow".to_owned(),
            adjudication: overflow_adj,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "tenant.safety_authorities",
            ..
        })
    ));
    // Rotating to empty set is also rejected fail-closed
    let clear_adj = verify_authority_adjudication(
        &store,
        &t_cap,
        &board_set,
        actor.clone(),
        root,
        "platform bootstrap validation check",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_cap.clone(),
            authorities: BTreeSet::new(),
            actor: auth_requester_principal(&t_cap, actor.clone())?,
            occurred_at_unix: now,
            reason: "cannot clear board".to_owned(),
            adjudication: clear_adj,
        }),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authorities.authorities",
            ..
        })
    ));

    for (id, cert) in [(&a1, "cert-adj-1"), (&a2, "cert-adj-2")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: "Adjudication Target".to_owned(),
            hostname: None,
            aliases: vec![auth_alias(cert, now - 100, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now - 50,
        })?;
    }

    let mut base_profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    base_profile
        .authorized_override_approvers
        .insert(delegate.clone());
    base_profile
        .authorized_service_health_issuers
        .insert(monitor_a.clone());
    base_profile
        .authorized_redundancy_issuers
        .insert(monitor_a.clone());
    base_profile.required_additional_sources.insert(
        "biomed-interlock".to_owned(),
        additional_source_policy([monitor_a.clone()], [SafetyProperty::ServiceHealth]),
    );

    // Canonical digest is deterministic and changes whenever ANY security-relevant field changes
    let base_digest = base_profile.canonical_digest()?;
    assert_eq!(base_digest, base_profile.canonical_digest()?);
    let mutations: Vec<DeviceSafetyProfile> = vec![
        {
            let mut p = base_profile.clone();
            p.criticality = DeviceCriticality::ClinicalLifeCritical;
            p
        },
        {
            let mut p = base_profile.clone();
            p.accountable_owner = outsider.clone();
            p
        },
        {
            let mut p = base_profile.clone();
            p.authorized_override_approvers.insert(outsider.clone());
            p
        },
        {
            let mut p = base_profile.clone();
            p.supported_paths.insert(ManagementPath::Ssh);
            p
        },
        {
            let mut p = base_profile.clone();
            p.permitted_intrusive_actions
                .insert("service.restart".to_owned());
            p
        },
        {
            let mut p = base_profile.clone();
            p.vendor_excluded_actions
                .insert("kernel.upgrade".to_owned());
            p
        },
        {
            let mut p = base_profile.clone();
            p.authorized_service_health_issuers
                .insert(monitor_b.clone());
            p
        },
        {
            let mut p = base_profile.clone();
            p.authorized_redundancy_issuers.insert(monitor_b.clone());
            p
        },
        {
            let mut p = base_profile.clone();
            p.max_assertion_age_secs = 60;
            p
        },
        {
            let mut p = base_profile.clone();
            p.required_additional_sources.insert(
                "nurse-station".to_owned(),
                additional_source_policy([monitor_b], [SafetyProperty::ServiceHealth]),
            );
            p
        },
        {
            let mut p = base_profile.clone();
            p.required_additional_sources.insert(
                "biomed-interlock".to_owned(),
                additional_source_policy(
                    [monitor_a],
                    [SafetyProperty::ServiceHealth, SafetyProperty::Redundancy],
                ),
            );
            p
        },
    ];
    for mutated in &mutations {
        assert_ne!(mutated.canonical_digest()?, base_digest);
    }

    // VerifiedSafetyProfileAdjudication::verify enforces fields & cryptographic verifier
    let verifier = test_verifier_context();
    let valid_raw = SafetyProfileAdjudication {
        approval_id: "adj-base-01".to_owned(),
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        previous_profile_revision: 0,
        previous_profile_digest: None,
        previous_criticality: DeviceCriticality::Unknown,
        proposed_criticality: DeviceCriticality::Standard,
        proposed_profile_digest: base_digest,
        requested_by: actor.clone(),
        approver: board_member.clone(),
        issued_at_unix: now,
        expires_at_unix: now + 300,
        justification: "board approved initial profile".to_owned(),
    };
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: nil_t,
                ..valid_raw.clone()
            },
            "safety-adjudication-sig-test",
            &verifier,
        ),
        Err(InventoryError::NilTenant)
    ));
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(valid_raw.clone(), "   ", &verifier,),
        Err(InventoryError::InvalidField {
            field: "safety_profile_adjudication.auth_evidence_ref",
            ..
        })
    ));
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(
            valid_raw.clone(),
            "safety-adjudication-sig-test",
            &fail_closed_verifiers(),
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));
    let verified = VerifiedSafetyProfileAdjudication::verify(
        valid_raw.clone(),
        "safety-adjudication-sig-test",
        &verifier,
    )?;
    assert_eq!(verified.adjudication(), &valid_raw);
    assert_eq!(verified.auth_evidence_ref(), "safety-adjudication-sig-test");

    // Initial profile creation rejected while tenant_safety_authorities is empty
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "no board configured".to_owned(),
            adjudication: Some(verified),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Configure tenant safety authority -> board_member succeeds; outsider still rejected
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board_member.clone()]),
        actor.clone(),
        now,
    )?;
    assert_eq!(
        store.tenant_safety_authorities(&t)?,
        BTreeSet::from([board_member.clone()])
    );
    let outsider_adj = verify_profile_adjudication(
        &store,
        &base_profile,
        actor.clone(),
        outsider.clone(),
        "unauthorized approval",
        now,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "outsider initial approval".to_owned(),
            adjudication: Some(outsider_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Mismatched tenant_id, asset_id, previous_criticality, proposed_criticality, digest rejected
    let wrong_tenant_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t_b,
            ..valid_raw.clone()
        },
        "safety-adjudication-sig-test-wt",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong tenant adj".to_owned(),
            adjudication: Some(wrong_tenant_adj),
        }),
        Err(InventoryError::TenantMismatch)
    ));
    let wrong_asset_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            asset_id: a2,
            ..valid_raw.clone()
        },
        "safety-adjudication-sig-test-wa",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong asset adj".to_owned(),
            adjudication: Some(wrong_asset_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let wrong_prev_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            previous_criticality: DeviceCriticality::Standard,
            ..valid_raw.clone()
        },
        "safety-adjudication-sig-test-wp",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong prev crit adj".to_owned(),
            adjudication: Some(wrong_prev_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let wrong_prop_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            proposed_criticality: DeviceCriticality::BusinessCritical,
            ..valid_raw.clone()
        },
        "safety-adjudication-sig-test-wpr",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong proposed crit adj".to_owned(),
            adjudication: Some(wrong_prop_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let mut tampered_profile = base_profile.clone();
    tampered_profile
        .permitted_intrusive_actions
        .insert("tampered.action".to_owned());
    let tampered_adj = VerifiedSafetyProfileAdjudication::verify(
        valid_raw.clone(),
        "safety-adjudication-sig-test-tamp",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: tampered_profile,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "digest mismatch after signing".to_owned(),
            adjudication: Some(tampered_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Authorized board_member initial approval succeeds
    let initial_verified = VerifiedSafetyProfileAdjudication::verify(
        valid_raw,
        "safety-adjudication-sig-test-init",
        &verifier,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: base_profile.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "authorized initial profile".to_owned(),
        adjudication: Some(initial_verified),
    })?;

    // On an existing profile, accountable_owner and authorized_override_approvers may approve
    // operational path expansion, while outsider is rejected and governance/criticality changes
    // strictly require a tenant safety authority.
    clock.set(now + 5);
    let mut expanded = base_profile.clone();
    expanded.supported_paths.insert(ManagementPath::Ssh);
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: expanded.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 5,
            reason: "outsider tries to weaken".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &expanded,
                actor.clone(),
                outsider.clone(),
                "outsider approval",
                now + 5,
            )?),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: expanded.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 5,
        reason: "delegate authorizes ssh path".to_owned(),
        adjudication: Some(verify_profile_adjudication(
            &store,
            &expanded,
            actor.clone(),
            delegate.clone(),
            "delegate signed ssh expansion",
            now + 5,
        )?),
    })?;

    // Owner/delegate CANNOT approve accountable_owner transfer (requires tenant safety authority)
    let mut transfer_owner = expanded.clone();
    transfer_owner.accountable_owner = outsider;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: transfer_owner.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 5,
            reason: "delegate cannot transfer accountable owner".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &transfer_owner,
                actor.clone(),
                delegate,
                "delegate unauthorized governance change",
                now + 5,
            )?),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: transfer_owner.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 5,
            reason: "owner cannot transfer accountable owner".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &transfer_owner,
                actor.clone(),
                owner.clone(),
                "owner unauthorized governance change",
                now + 5,
            )?),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    clock.set(now + 10);
    let mut expanded2 = expanded;
    expanded2.supported_paths.insert(ManagementPath::WinRm);
    let winrm_adj = verify_profile_adjudication(
        &store,
        &expanded2,
        actor.clone(),
        owner,
        "owner signed winrm expansion",
        now + 10,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: expanded2,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: now + 10,
        reason: "owner authorizes winrm path".to_owned(),
        adjudication: Some(winrm_adj),
    })?;
    Ok(())
}

#[test]
fn safety_profile_adjudication_lattice_and_weakening_guards_are_exhaustive() -> TestResult {
    // Exhaustive 7x7 criticality lattice check
    let all = [
        DeviceCriticality::Unknown,
        DeviceCriticality::Standard,
        DeviceCriticality::BusinessCritical,
        DeviceCriticality::ClinicalSupport,
        DeviceCriticality::ClinicalLifeCritical,
        DeviceCriticality::OtControl,
        DeviceCriticality::VendorManaged,
    ];
    for prev in all {
        for next in all {
            let expected_no_adjudication = prev == next
                || matches!(next, DeviceCriticality::Unknown)
                || (!prev.is_passive_only_default() && next.is_passive_only_default());
            assert_eq!(
                criticality_change_requires_adjudication(prev, next),
                !expected_no_adjudication,
                "mismatch for transition {prev:?} -> {next:?}"
            );
        }
    }

    let t = tenant_a()?;
    let a1 = asset_id(0xF3)?;
    let owner = principal("owner@hospital.example")?;
    let owner2 = principal("owner-2@hospital.example")?;
    let delegate = principal("delegate@hospital.example")?;
    let monitor_a = principal("monitor-a@hospital.example")?;
    let monitor_b = principal("monitor-b@hospital.example")?;

    let mut base = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    base.authorized_override_approvers.insert(delegate.clone());
    base.authorized_service_health_issuers
        .insert(monitor_a.clone());
    base.authorized_redundancy_issuers.insert(monitor_a.clone());
    base.required_additional_sources.insert(
        "biomed-interlock".to_owned(),
        additional_source_policy(
            [monitor_a.clone(), monitor_b.clone()],
            [SafetyProperty::ServiceHealth, SafetyProperty::Redundancy],
        ),
    );

    // Initial creation (even to Unknown) ALWAYS requires adjudication (blocks 2-step escalation)
    let mut init_unknown = base.clone();
    init_unknown.criticality = DeviceCriticality::Unknown;
    assert!(safety_profile_update_requires_adjudication(
        None,
        &init_unknown
    ));

    // No-op does not require adjudication
    assert!(!safety_profile_update_requires_adjudication(
        Some(&base),
        &base
    ));

    // Every single weakening category MUST require adjudication
    let weakenings: Vec<(&str, DeviceSafetyProfile)> = vec![
        ("remove vendor exclusion", {
            let mut p = base.clone();
            p.vendor_excluded_actions.clear();
            p
        }),
        ("add permitted intrusive action", {
            let mut p = base.clone();
            p.permitted_intrusive_actions
                .insert("reboot.graceful".to_owned());
            p
        }),
        ("add supported management path", {
            let mut p = base.clone();
            p.supported_paths.insert(ManagementPath::Ssh);
            p
        }),
        ("add service health issuer", {
            let mut p = base.clone();
            p.authorized_service_health_issuers
                .insert(monitor_b.clone());
            p
        }),
        ("add redundancy issuer", {
            let mut p = base.clone();
            p.authorized_redundancy_issuers.insert(monitor_b.clone());
            p
        }),
        ("increase max_assertion_age_secs", {
            let mut p = base.clone();
            p.max_assertion_age_secs += 1;
            p
        }),
        ("remove required additional source", {
            let mut p = base.clone();
            p.required_additional_sources.clear();
            p
        }),
        ("add issuer to required additional source", {
            let mut p = base.clone();
            p.required_additional_sources.insert(
                "biomed-interlock".to_owned(),
                additional_source_policy(
                    [monitor_a.clone(), monitor_b.clone(), owner2.clone()],
                    [SafetyProperty::ServiceHealth, SafetyProperty::Redundancy],
                ),
            );
            p
        }),
        (
            "widen permitted properties on required additional source",
            {
                let mut p = base.clone();
                p.required_additional_sources.insert(
                    "biomed-interlock".to_owned(),
                    additional_source_policy(
                        [monitor_a.clone(), monitor_b.clone()],
                        [
                            SafetyProperty::ServiceHealth,
                            SafetyProperty::Redundancy,
                            SafetyProperty::ActiveUse,
                        ],
                    ),
                );
                p
            },
        ),
        ("change accountable_owner", {
            let mut p = base.clone();
            p.accountable_owner = owner2;
            p
        }),
        ("add override approver", {
            let mut p = base.clone();
            p.authorized_override_approvers.insert(monitor_b.clone());
            p
        }),
        ("remove override approver", {
            let mut p = base.clone();
            p.authorized_override_approvers.remove(&delegate);
            p
        }),
    ];
    for (label, candidate) in &weakenings {
        assert!(
            safety_profile_update_requires_adjudication(Some(&base), candidate),
            "weakening '{label}' MUST require adjudication"
        );
    }

    // Every strictly tightening category MUST succeed without adjudication
    let tightenings: Vec<(&str, DeviceSafetyProfile)> = vec![
        ("add vendor exclusion", {
            let mut p = base.clone();
            p.vendor_excluded_actions.insert("bios.flash".to_owned());
            p
        }),
        ("remove permitted intrusive action", {
            let mut p = base.clone();
            p.permitted_intrusive_actions.remove("firmware.update");
            p
        }),
        ("remove supported path", {
            let mut p = base.clone();
            p.supported_paths.remove(&ManagementPath::VendorApi);
            p
        }),
        ("remove service health issuer", {
            let mut p = base.clone();
            p.authorized_service_health_issuers.clear();
            p
        }),
        ("remove redundancy issuer", {
            let mut p = base.clone();
            p.authorized_redundancy_issuers.clear();
            p
        }),
        ("decrease max_assertion_age_secs", {
            let mut p = base.clone();
            p.max_assertion_age_secs -= 1;
            p
        }),
        ("add new required additional source", {
            let mut p = base.clone();
            p.required_additional_sources.insert(
                "pharmacy-gate".to_owned(),
                additional_source_policy([monitor_a.clone()], [SafetyProperty::ServiceHealth]),
            );
            p
        }),
        ("narrow issuers on retained required additional source", {
            let mut p = base.clone();
            p.required_additional_sources.insert(
                "biomed-interlock".to_owned(),
                additional_source_policy(
                    [monitor_a.clone()],
                    [SafetyProperty::ServiceHealth, SafetyProperty::Redundancy],
                ),
            );
            p
        }),
        (
            "narrow permitted properties on retained required additional source",
            {
                let mut p = base.clone();
                p.required_additional_sources.insert(
                    "biomed-interlock".to_owned(),
                    additional_source_policy([monitor_a], [SafetyProperty::ServiceHealth]),
                );
                p
            },
        ),
    ];
    for (label, candidate) in &tightenings {
        assert!(
            !safety_profile_update_requires_adjudication(Some(&base), candidate),
            "strict tightening '{label}' should not require adjudication"
        );
    }
    Ok(())
}

#[test]
fn merge_adjudication_enforces_safety_profile_reconciliation_and_atomicity() -> TestResult {
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let a_std = asset_id(0xF4)?;
    let a_clin = asset_id(0xF5)?;
    let a_unprof = asset_id(0xF6)?;
    let a_stricter = asset_id(0xF7)?;
    let a_weaker = asset_id(0xF8)?;
    let actor = principal("ops-merge@hospital.example")?;
    let board = principal("safety-board@hospital.example")?;
    let owner = principal("owner@hospital.example")?;
    let outsider = principal("outsider@hospital.example")?;
    let now = 1_700_040_000u64;
    let (clock, mut store) = clocked_store(now);

    store.provision_tenant(&t)?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;
    for (id, cert) in [
        (&a_std, "cert-m-std"),
        (&a_clin, "cert-m-clin"),
        (&a_unprof, "cert-m-unprof"),
        (&a_stricter, "cert-m-stricter"),
        (&a_weaker, "cert-m-weaker"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: "Merge Safety Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias(cert, now - 100, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now - 50,
        })?;
    }

    let std_prof = sample_profile(
        t.clone(),
        a_std.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    let clin_prof = sample_profile(
        t.clone(),
        a_clin.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    let mut stricter_prof = sample_profile(
        t.clone(),
        a_stricter.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    stricter_prof
        .vendor_excluded_actions
        .insert("kernel.reboot".to_owned());
    stricter_prof.max_assertion_age_secs = 120;
    let weaker_prof = sample_profile(
        t.clone(),
        a_weaker.clone(),
        DeviceCriticality::Standard,
        owner,
    );

    for p in [&std_prof, &clin_prof, &stricter_prof, &weaker_prof] {
        store.upsert_safety_profile(profile_update_request(
            &store,
            p.clone(),
            actor.clone(),
            now,
            Some(board.clone()),
        )?)?;
    }

    // 1. Retiring ClinicalLifeCritical (a_clin) into Standard (a_std) WITHOUT reconciliation fails closed
    clock.set(now + 10);
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 10,
            reason: "unsafe clinical into standard merge".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Both assets remain untouched
    assert_eq!(
        store
            .get_asset(&t, &a_clin)?
            .ok_or("missing a_clin")?
            .lifecycle_state,
        AssetLifecycleState::Active
    );

    // 2. Retiring unprofiled (a_unprof) into Standard (a_std) WITHOUT reconciliation fails closed
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_unprof.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 10,
            reason: "unprofiled into standard without reconciliation".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 3. Merging weaker retired (a_weaker) into strictly tighter survivor (a_stricter) SUCCEEDS without reconciliation
    clock.set(now + 12);
    let merged_strict = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_stricter.clone(),
        retired_asset_ids: BTreeSet::from([a_weaker.clone()]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 12,
        reason: "stricter survivor dominates weaker retired asset".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert_eq!(merged_strict.asset_id, a_stricter);
    assert_eq!(
        store
            .get_asset(&t, &a_weaker)?
            .ok_or("missing a_weaker")?
            .lifecycle_state,
        AssetLifecycleState::Retired
    );

    // 4. Invalid MergeSafetyReconciliation cases fail closed
    clock.set(now + 15);
    let mut wrong_tenant_prof = std_prof.clone();
    wrong_tenant_prof.tenant_id = t_b;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "wrong tenant in reconciliation".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: wrong_tenant_prof,
                adjudications: Vec::new(),
            }),
        }),
        Err(InventoryError::TenantMismatch)
    ));

    let mut wrong_asset_prof = std_prof.clone();
    wrong_asset_prof.asset_id = a_clin.clone();
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "wrong survivor asset id in reconciliation".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: wrong_asset_prof,
                adjudications: Vec::new(),
            }),
        }),
        Err(InventoryError::InvalidField {
            field: "merge.safety_reconciliation.reconciled_profile.asset_id",
            ..
        })
    ));

    // Extraneous asset_id adjudication rejected
    let clin_adj_extra = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_clin.clone(),
        actor.clone(),
        board.clone(),
        "board approved clinical->standard merge reconciliation",
        now + 15,
    )?;
    let extra_adj = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_unprof.clone(),
        actor.clone(),
        board.clone(),
        "uninvolved asset",
        now + 15,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "extraneous adjudication".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: std_prof.clone(),
                adjudications: vec![clin_adj_extra, extra_adj],
            }),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Duplicate asset_id adjudication rejected
    let clin_adj_dup1 = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_clin.clone(),
        actor.clone(),
        board.clone(),
        "dup 1",
        now + 15,
    )?;
    let clin_adj_dup2 = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_clin.clone(),
        actor.clone(),
        board.clone(),
        "dup 2",
        now + 15,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "duplicate adjudication".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: std_prof.clone(),
                adjudications: vec![clin_adj_dup1, clin_adj_dup2],
            }),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Unauthorized approver rejected
    let unauth_clin_adj = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_clin.clone(),
        actor.clone(),
        outsider,
        "outsider merge approval",
        now + 15,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "unauthorized merge adjudication".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: std_prof.clone(),
                adjudications: vec![unauth_clin_adj],
            }),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Missing adjudication for a_clin when reconciled_profile is Standard fails closed
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "missing clinical adjudication".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: std_prof.clone(),
                adjudications: Vec::new(),
            }),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 5. Valid MergeSafetyReconciliation with board adjudication succeeds and emits SafetyProfileChanged + AssetIdentityMerged
    clock.set(now + 20);
    let clin_adj = verify_profile_adjudication_for_store(
        &store,
        &std_prof,
        a_clin.clone(),
        actor.clone(),
        board.clone(),
        "board approved clinical->standard merge reconciliation",
        now + 20,
    )?;
    let _ = store.drain_outbox(&t)?;
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_std.clone(),
        retired_asset_ids: BTreeSet::from([a_clin]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 20,
        reason: "verified clinical decommission merge".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: Some(MergeSafetyReconciliation {
            reconciled_profile: std_prof.clone(),
            adjudications: vec![clin_adj],
        }),
    })?;
    assert_eq!(merged.asset_id, a_std);
    assert_eq!(
        store.get_safety_profile(&t, &a_std)?,
        Some(std_prof.clone())
    );
    let events = store.drain_outbox(&t)?;
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::SafetyProfileChanged)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetIdentityMerged)
    );

    // 6. History capacity pre-check prevents partial mutation when survivor needs 2 history slots (SafetyProfileUpdated + Merged)
    let mut p_fill = std_prof;
    while store.identity_history(&t, &a_std)?.len() < MAX_HISTORY_PER_ASSET - 1 {
        let step = u64::try_from(store.identity_history(&t, &a_std)?.len())?;
        let ts = now + 30 + step;
        clock.set(ts);
        let adj = if p_fill.supported_paths.contains(&ManagementPath::Ssh) {
            p_fill.supported_paths.remove(&ManagementPath::Ssh);
            None
        } else {
            p_fill.supported_paths.insert(ManagementPath::Ssh);
            Some(verify_profile_adjudication(
                &store,
                &p_fill,
                actor.clone(),
                board.clone(),
                "fill history",
                ts,
            )?)
        };
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p_fill.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: ts,
            reason: "fill history".to_owned(),
            adjudication: adj,
        })?;
    }
    // 6. Ring-buffer history allows merge with 2 history writes (SafetyProfileUpdated + Merged)
    //    to succeed cleanly at MAX_HISTORY_PER_ASSET - 1 while advancing evicted floor by 1
    assert_eq!(
        store.identity_history(&t, &a_std)?.len(),
        MAX_HISTORY_PER_ASSET - 1
    );
    assert_eq!(store.identity_history_evicted_floor(&t, &a_std)?, None);
    let first_std_hist_seq = store.identity_history(&t, &a_std)?[0].event_seq;
    clock.set(now + 500);
    let unprof_adj = verify_profile_adjudication_for_store(
        &store,
        &p_fill,
        a_unprof.clone(),
        actor.clone(),
        board,
        "approve unprofiled merge",
        now + 500,
    )?;
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_std.clone(),
        retired_asset_ids: BTreeSet::from([a_unprof.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: now + 500,
        reason: "ring-buffer merge".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: Some(MergeSafetyReconciliation {
            reconciled_profile: p_fill,
            adjudications: vec![unprof_adj],
        }),
    })?;
    assert_eq!(
        store.identity_history(&t, &a_std)?.len(),
        MAX_HISTORY_PER_ASSET
    );
    assert_eq!(
        store.identity_history_evicted_floor(&t, &a_std)?,
        Some(first_std_hist_seq)
    );
    assert_eq!(
        store
            .get_asset(&t, &a_unprof)?
            .ok_or("missing a_unprof")?
            .lifecycle_state,
        AssetLifecycleState::Retired
    );
    Ok(())
}

#[test]
fn adjudication_single_use_ttl_revision_digest_and_batch_replay_enforced() -> TestResult {
    let now = 1_700_080_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let owner = principal("owner@hospital.example")?;
    let board = principal("safety-board@hospital.example")?;
    let a1 = asset_id(0xE1)?;
    let a2 = asset_id(0xE2)?;
    let a3 = asset_id(0xE3)?;

    store.provision_tenant(&t)?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    for (aid, fqdn) in [
        (a1.clone(), "adj-replay-1.hospital.example"),
        (a2.clone(), "adj-replay-2.hospital.example"),
        (a3.clone(), "adj-replay-3.hospital.example"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid,
            display_name: fqdn.to_owned(),
            hostname: Some(fqdn.to_owned()),
            aliases: vec![auth_alias_for(&t, fqdn, now - 60, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?;
    }

    let verifier = test_verifier_context();

    let p1 = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
    let p1_digest = p1.canonical_digest()?;

    // 1. Over-TTL adjudication fails at verify() boundary
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-over-ttl".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_digest,
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 1,
                justification: "too long ttl".to_owned(),
            },
            "safety-adjudication-sig-over-ttl",
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_profile_adjudication.expires_at_unix",
            ..
        })
    ));

    // 2. Expired adjudication and future-issued adjudication fail closed
    let expired_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-expired".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now - 200,
            expires_at_unix: now - 1,
            justification: "expired".to_owned(),
        },
        "safety-adjudication-sig-expired",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "expired adjudication".to_owned(),
            adjudication: Some(expired_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let future_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-future".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 100,
            justification: "future issued".to_owned(),
        },
        "safety-adjudication-sig-future",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "future issued".to_owned(),
            adjudication: Some(future_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 3. Valid initial creation consumes approval_id and auth_evidence_ref
    let first_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-single-use-1".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "initial standard profile".to_owned(),
        },
        "safety-adjudication-sig-single-use-1",
        &verifier,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: p1.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "initial profile".to_owned(),
        adjudication: Some(first_adj),
    })?;
    assert_eq!(store.safety_profile_revision(&t, &a1)?, 1);

    // 4. Stale previous_profile_revision and mismatched previous_profile_digest fail closed
    let mut p1_relaxed = p1.clone();
    p1_relaxed
        .permitted_intrusive_actions
        .insert("service.restart".to_owned());
    let p1_relaxed_digest = p1_relaxed.canonical_digest()?;

    // Revision 0 with Some(digest) fails at verify() boundary
    assert!(matches!(
        VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-rev0-with-digest".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: Some(p1_digest),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_relaxed_digest,
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "invalid rev0 digest".to_owned(),
            },
            "safety-adjudication-sig-rev0-digest",
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_profile_adjudication.previous_profile_revision",
            ..
        })
    ));

    let stale_rev_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-stale-rev".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_relaxed_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "stale rev".to_owned(),
        },
        "safety-adjudication-sig-stale-rev",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1_relaxed.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "stale revision".to_owned(),
            adjudication: Some(stale_rev_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let wrong_prev_digest_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-wrong-prev-digest".to_owned(),
            previous_profile_revision: 1,
            previous_profile_digest: Some(Sha256Digest::from_bytes([0x99; 32])),
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_relaxed_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "wrong prev digest".to_owned(),
        },
        "safety-adjudication-sig-wrong-prev-digest",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1_relaxed.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong prev digest".to_owned(),
            adjudication: Some(wrong_prev_digest_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 5. Replaying consumed approval_id or consumed auth_evidence_ref fails closed
    let replay_id_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-single-use-1".to_owned(),
            previous_profile_revision: 1,
            previous_profile_digest: Some(p1_digest),
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_relaxed_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "replay id".to_owned(),
        },
        "safety-adjudication-sig-fresh-ref",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1_relaxed.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay approval id".to_owned(),
            adjudication: Some(replay_id_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let replay_ref_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-fresh-id".to_owned(),
            previous_profile_revision: 1,
            previous_profile_digest: Some(p1_digest),
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1_relaxed_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "replay sig ref".to_owned(),
        },
        "safety-adjudication-sig-single-use-1",
        &verifier,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1_relaxed,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay auth ref".to_owned(),
            adjudication: Some(replay_ref_adj),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 6. Intra-batch duplicate approval_id in MergeSafetyReconciliation fails closed
    clock.advance(5);
    let t_merge = clock.now_unix();
    let dup_a2 = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a2.clone(),
            approval_id: "adj-batch-dup".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: t_merge,
            expires_at_unix: t_merge + 300,
            justification: "batch dup 1".to_owned(),
        },
        "safety-adjudication-sig-batch-1",
        &verifier,
    )?;
    let dup_a3 = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a3.clone(),
            approval_id: "adj-batch-dup".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board,
            issued_at_unix: t_merge,
            expires_at_unix: t_merge + 300,
            justification: "batch dup 2".to_owned(),
        },
        "safety-adjudication-sig-batch-2",
        &verifier,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1,
            retired_asset_ids: BTreeSet::from([a2, a3]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor)?,
            occurred_at_unix: t_merge,
            reason: "intra-batch duplicate approval id".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: p1,
                adjudications: vec![dup_a2, dup_a3],
            }),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    Ok(())
}

#[test]
fn tenant_authority_governance_rotation_and_audit_history() -> TestResult {
    let now = 1_700_081_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let owner = principal("owner@hospital.example")?;
    let board_1 = principal("board-1@hospital.example")?;
    let board_2 = principal("board-2@hospital.example")?;
    let local_approver = principal("local-approver@hospital.example")?;
    let issuer_1 = principal("his-1@hospital.example")?;
    let issuer_2 = principal("his-2@hospital.example")?;
    let a1 = asset_id(0xE4)?;

    let root = platform_root_authority()?;
    let board_1_set = BTreeSet::from([board_1.clone()]);
    // Unprovisioned tenant fails closed on authority bootstrap
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: board_1_set.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "unprovisioned bootstrap".to_owned(),
            adjudication: verify_authority_adjudication(
                &store,
                &t,
                &board_1_set,
                actor.clone(),
                root.clone(),
                "unprovisioned bootstrap",
                now,
            )?,
        }),
        Err(InventoryError::TenantNotFound(_))
    ));

    store.provision_tenant(&t)?;
    // Empty bootstrap fails closed
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::new(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "empty bootstrap".to_owned(),
            adjudication: verify_authority_adjudication(
                &store,
                &t,
                &board_1_set,
                actor.clone(),
                root.clone(),
                "empty bootstrap",
                now,
            )?,
        }),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authorities.authorities",
            ..
        })
    ));

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board_1.clone()]),
        actor.clone(),
        now,
    )?;
    assert_eq!(store.tenant_safety_authorities_revision(&t)?, 1);
    assert_eq!(store.tenant_safety_authority_history(&t)?.len(), 1);
    let boot_events = store.drain_outbox(&t)?;
    assert!(
        boot_events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged)
    );

    // Post-bootstrap mutation approved by an unauthorized principal (even platform root) fails closed
    let unauthorized_rot_adj = verify_authority_adjudication(
        &store,
        &t,
        &BTreeSet::from([board_1.clone(), board_2.clone()]),
        actor.clone(),
        root.clone(),
        "platform root cannot rotate post-bootstrap",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::from([board_1.clone(), board_2.clone()]),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 1,
            reason: "unauthorized post-bootstrap rotation".to_owned(),
            adjudication: unauthorized_rot_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Rejected authority adjudication signature fails closed at verify() boundary
    assert!(matches!(
        VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id: t.clone(),
                approval_id: "adj-auth-rejected".to_owned(),
                previous_authorities_revision: 1,
                previous_authorities_digest: canonical_safety_authorities_digest(
                    &t,
                    &BTreeSet::from([board_1.clone()]),
                )?,
                proposed_authorities_digest: canonical_safety_authorities_digest(
                    &t,
                    &BTreeSet::from([board_1.clone(), board_2.clone()]),
                )?,
                requested_by: actor.clone(),
                approver: board_1.clone(),
                issued_at_unix: now + 1,
                expires_at_unix: now + 301,
                justification: "invalid signature".to_owned(),
            },
            "safety-adjudication-sig-invalid",
            &fail_closed_verifiers(),
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));

    // Self-approval fails closed both at verify() boundary and at store boundary
    clock.set(now + 10);
    assert!(matches!(
        verify_authority_adjudication(
            &store,
            &t,
            &BTreeSet::from([board_1.clone(), board_2.clone()]),
            board_1.clone(),
            board_1.clone(),
            "self approve",
            now + 10,
        ),
        Err(err) if err.to_string().contains("must differ")
    ));
    let mismatched_requester_adj = verify_authority_adjudication(
        &store,
        &t,
        &BTreeSet::from([board_1.clone(), board_2.clone()]),
        actor.clone(),
        board_1.clone(),
        "approved for different requester",
        now + 10,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::from([board_1.clone(), board_2.clone()]),
            actor: auth_requester_principal(&t, board_1.clone())?,
            occurred_at_unix: now + 10,
            reason: "self rotation via mismatched requester".to_owned(),
            adjudication: mismatched_requester_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Valid independent rotation advances revision, records history, and emits outbox event
    rotate_authorities(
        &mut store,
        &t,
        BTreeSet::from([board_1.clone(), board_2.clone()]),
        actor.clone(),
        board_1.clone(),
        now + 10,
    )?;
    assert_eq!(store.tenant_safety_authorities_revision(&t)?, 2);
    let hist = store.tenant_safety_authority_history(&t)?;
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].revision, 1);
    assert_eq!(hist[0].approver, root);
    assert_eq!(hist[1].revision, 2);
    assert_eq!(hist[1].approver, board_1);
    let rot_events = store.drain_outbox(&t)?;
    assert!(
        rot_events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged)
    );

    // Asset-local override approver cannot approve governance field changes on DeviceSafetyProfile
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "gov-asset".to_owned(),
        hostname: Some("gov-asset.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-gov-asset", now, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 10,
    })?;
    let mut prof = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalSupport,
        owner,
    );
    prof.authorized_service_health_issuers.insert(issuer_1);
    prof.authorized_override_approvers
        .insert(local_approver.clone());
    let create_req = profile_update_request(
        &store,
        prof.clone(),
        actor.clone(),
        now + 10,
        Some(board_2.clone()),
    )?;
    store.upsert_safety_profile(create_req)?;

    // Changing governance principals (authorized_override_approvers) requires a tenant
    // authority, NOT a per-asset local_approver
    prof.authorized_override_approvers.insert(issuer_2);
    assert!(safety_profile_update_requires_tenant_authority(
        store.get_safety_profile(&t, &a1)?.as_ref(),
        &prof
    ));
    let local_req = profile_update_request(
        &store,
        prof.clone(),
        actor.clone(),
        now + 10,
        Some(local_approver),
    )?;
    assert!(matches!(
        store.upsert_safety_profile(local_req),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let board_req = profile_update_request(&store, prof, actor, now + 10, Some(board_2))?;
    store.upsert_safety_profile(board_req)?;
    assert_eq!(store.safety_profile_revision(&t, &a1)?, 2);
    Ok(())
}

#[test]
fn noop_safety_profile_and_safety_bounded_outbox_eviction_prevent_safety_liveness_dos() -> TestResult
{
    let now = 1_700_005_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xA1)?;
    let owner = principal("owner@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let actor = principal("operator@hospital.example")?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "icu-pump-01".to_owned(),
        hostname: Some("icu-pump-01.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    let profile = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
    let req = profile_update_request(
        &store,
        profile.clone(),
        actor.clone(),
        now,
        Some(board.clone()),
    )?;
    store.upsert_safety_profile(req)?;
    let rev_after_init = store.safety_profile_revision(&t, &a1)?;
    assert_eq!(rev_after_init, 1);

    // Identical no-op safety profile update fails closed without advancing revision
    let noop_req = profile_update_request(
        &store,
        profile.clone(),
        actor.clone(),
        now,
        Some(board.clone()),
    )?;
    assert!(matches!(
        store.upsert_safety_profile(noop_req),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert_eq!(store.safety_profile_revision(&t, &a1)?, rev_after_init);

    // Flood routine outbox events up to MAX_OUTBOX_EVENTS_PER_TENANT
    let _ = store.drain_outbox(&t)?;
    assert_eq!(store.outbox_evicted_floor(&t)?, None);
    for step in 0..MAX_OUTBOX_EVENTS_PER_TENANT {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: format!("icu-pump-01-{step}"),
            hostname: Some("icu-pump-01.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?;
    }
    // Further routine observation fails closed because routine outbox is full
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "icu-pump-01-overflow".to_owned(),
            hostname: Some("icu-pump-01.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "tenant.outbox",
            ..
        })
    ));
    // Safety-critical escalation succeeds by evicting oldest routine telemetry and advancing floor
    let mut escalated = profile;
    escalated.criticality = DeviceCriticality::ClinicalLifeCritical;
    let esc_req = profile_update_request(&store, escalated, actor, now, Some(board))?;
    store.upsert_safety_profile(esc_req)?;
    assert!(store.outbox_evicted_floor(&t)?.is_some());
    let drained = store.drain_outbox(&t)?;
    assert_eq!(drained.len(), MAX_OUTBOX_EVENTS_PER_TENANT);
    assert_eq!(
        drained.last().map(|ev| ev.kind),
        Some(InventoryDomainEventKind::SafetyProfileChanged)
    );

    // Nil-tenant eviction floor lookups fail closed
    assert_eq!(
        store.outbox_evicted_floor(&TenantId::nil()),
        Err(InventoryError::NilTenant)
    );
    assert_eq!(
        store.identity_history_evicted_floor(&TenantId::nil(), &a1),
        Err(InventoryError::NilTenant)
    );
    Ok(())
}

#[test]
fn expired_consumed_adjudications_allow_fresh_adjudications_while_blocking_active_replay()
-> TestResult {
    let now = 1_700_010_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xD3)?;
    let owner = principal("owner@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let actor = principal("operator@hospital.example")?;
    let accept = test_verifier_context();

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ttl-prune-host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-ttl-prune", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    let p1 = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    let adj1 = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "ttl-adj-1".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p1.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 120,
            justification: "initial classification".to_owned(),
        },
        "safety-adjudication-sig-ttl-1",
        &accept,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: p1.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "initial classification".to_owned(),
        adjudication: Some(adj1),
    })?;

    // Active replay of approval_id before expiry is blocked
    let p2 = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner,
    );
    let active_replay = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "ttl-adj-1".to_owned(),
            previous_profile_revision: 1,
            previous_profile_digest: Some(p1.canonical_digest()?),
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::ClinicalLifeCritical,
            proposed_profile_digest: p2.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 200,
            justification: "active replay".to_owned(),
        },
        "safety-adjudication-sig-ttl-2-fresh",
        &accept,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p2.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 10,
            reason: "active replay".to_owned(),
            adjudication: Some(active_replay),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Advance trusted clock past adj1 expiry (now + 120)
    let later = now + 200;
    clock.set(later);

    // Old expired adjudication fails window check
    let expired_reuse = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "ttl-adj-1".to_owned(),
            previous_profile_revision: 1,
            previous_profile_digest: Some(p1.canonical_digest()?),
            previous_criticality: DeviceCriticality::Standard,
            proposed_criticality: DeviceCriticality::ClinicalLifeCritical,
            proposed_profile_digest: p2.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 120,
            justification: "expired old adj".to_owned(),
        },
        "safety-adjudication-sig-ttl-1",
        &accept,
    )?;
    assert!(matches!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p2.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: later,
            reason: "expired old adj".to_owned(),
            adjudication: Some(expired_reuse),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Fresh adjudication with fresh window succeeds cleanly after pruning expired records
    let fresh_adj = verify_profile_adjudication(
        &store,
        &p2,
        actor.clone(),
        board,
        "fresh after expiry",
        later,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: p2,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: later,
        reason: "fresh after expiry".to_owned(),
        adjudication: Some(fresh_adj),
    })?;
    assert_eq!(store.safety_profile_revision(&t, &a1)?, 2);
    Ok(())
}

#[test]
fn safety_authority_bootstrap_update_and_snapshot_read_guards() -> TestResult {
    let now = 1_700_000_000u64;
    let (_clock, mut store) = clocked_store(now);
    let root = platform_root_authority()?;
    let actor = principal("operator@hospital.example")?;
    let board_a = principal("board-a@hospital.example")?;
    let board_b = principal("board-b@hospital.example")?;
    let t = tenant_a()?;
    let t_other = tenant_b()?;
    let accept = test_verifier_context();
    let qc_accept = test_verifier_context();

    let empty_digest = canonical_safety_authorities_digest(&t, &BTreeSet::new())?;
    let set_a = BTreeSet::from([board_a.clone()]);
    let set_b = BTreeSet::from([board_a.clone(), board_b.clone()]);
    let digest_a = canonical_safety_authorities_digest(&t, &set_a)?;
    let digest_b = canonical_safety_authorities_digest(&t, &set_b)?;

    let make_auth_adj = |tenant_id: TenantId,
                         approval_id: &str,
                         prev_rev: u64,
                         prev_digest: Sha256Digest,
                         prop_digest: Sha256Digest,
                         approver: PrincipalId,
                         issued_at_unix: u64,
                         expires_at_unix: u64,
                         sig: &str|
     -> Result<VerifiedTenantSafetyAuthorityAdjudication, InventoryError> {
        VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id,
                approval_id: approval_id.to_owned(),
                previous_authorities_revision: prev_rev,
                previous_authorities_digest: prev_digest,
                proposed_authorities_digest: prop_digest,
                requested_by: actor.clone(),
                approver,
                issued_at_unix,
                expires_at_unix,
                justification: "authority lifecycle check".to_owned(),
            },
            sig,
            &accept,
        )
    };

    // 1. provision_tenant_with_safety_authorities fail-closed guards
    let empty_boot_adj = make_auth_adj(
        t.clone(),
        "boot-empty",
        0,
        empty_digest,
        digest_a,
        root.clone(),
        now,
        now + 600,
        "sig-boot-empty",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::new(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "empty".to_owned(),
            adjudication: empty_boot_adj,
        }),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authorities.authorities",
            ..
        })
    ));

    let wrong_tenant_adj = make_auth_adj(
        t_other.clone(),
        "boot-wrong-tenant",
        0,
        empty_digest,
        digest_a,
        root.clone(),
        now,
        now + 600,
        "sig-boot-wrong-tenant",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong tenant".to_owned(),
            adjudication: wrong_tenant_adj,
        }),
        Err(InventoryError::TenantMismatch)
    ));

    let bad_prev_digest = make_auth_adj(
        t.clone(),
        "boot-bad-prev",
        0,
        digest_a,
        digest_a,
        root.clone(),
        now,
        now + 600,
        "sig-boot-bad-prev",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "bad prev digest".to_owned(),
            adjudication: bad_prev_digest,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let bad_prop_digest = make_auth_adj(
        t.clone(),
        "boot-bad-prop",
        0,
        empty_digest,
        digest_b,
        root.clone(),
        now,
        now + 600,
        "sig-boot-bad-prop",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "bad prop digest".to_owned(),
            adjudication: bad_prop_digest,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let expired_boot = make_auth_adj(
        t.clone(),
        "boot-expired",
        0,
        empty_digest,
        digest_a,
        root.clone(),
        now - 100,
        now - 10,
        "sig-boot-expired",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "expired".to_owned(),
            adjudication: expired_boot,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let self_approve_boot = make_auth_adj(
        t.clone(),
        "boot-self-approve",
        0,
        empty_digest,
        digest_a,
        root.clone(),
        now,
        now + 600,
        "sig-boot-self-approve",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: auth_requester_principal(&t, root.clone())?,
            occurred_at_unix: now,
            reason: "self approve".to_owned(),
            adjudication: self_approve_boot,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Succeed bootstrap for t, then verify re-bootstrap is refused.
    let valid_boot = make_auth_adj(
        t.clone(),
        "boot-valid",
        0,
        empty_digest,
        digest_a,
        root.clone(),
        now,
        now + 600,
        "sig-boot-valid",
    )?;
    store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: t.clone(),
        authorities: set_a.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "initial bootstrap".to_owned(),
        adjudication: valid_boot,
    })?;
    let re_boot = make_auth_adj(
        t.clone(),
        "boot-second",
        0,
        empty_digest,
        digest_b,
        root.clone(),
        now,
        now + 600,
        "sig-boot-second",
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "already bootstrapped".to_owned(),
            adjudication: re_boot,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Pre-existing rev-0 tenant cannot clear quarantine before authorities bootstrap.
    let t_rev0 = TenantId::parse("01960000-0000-7000-8000-000000000099")?;
    store.provision_tenant(&t_rev0)?;
    let a_r1 = asset_id(91)?;
    let a_r2 = asset_id(92)?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_rev0.clone(),
        proposed_asset_id: a_r1.clone(),
        display_name: "Rev0 Node 1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t_rev0, "ek-r0-1", now, None)?],
        actor: auth_requester_principal(&t_rev0, actor.clone())?,
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_rev0.clone(),
        proposed_asset_id: a_r2.clone(),
        display_name: "Rev0 Node 2".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t_rev0, "ek-r0-2", now, None)?],
        actor: auth_requester_principal(&t_rev0, actor.clone())?,
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_rev0.clone(),
        proposed_asset_id: asset_id(93)?,
        display_name: "Rev0 Collision".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t_rev0, "ek-r0-1", now, None)?,
            auth_alias_for(&t_rev0, "ek-r0-2", now, None)?,
        ],
        actor: auth_requester_principal(&t_rev0, actor.clone())?,
        observed_at_unix: now,
    })?;
    let clearance = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t_rev0.clone(),
            asset_id: a_r1.clone(),
            approval_id: "rev0-consumed-id".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::from([a_r2]),
            requested_by: actor.clone(),
            approver: root,
            issued_at_unix: now,
            expires_at_unix: now + 600,
            justification: "clear rev0 quarantine".to_owned(),
        },
        "sig-rev0-consumed",
        &qc_accept,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t_rev0.clone(),
            asset_id: a_r1,
            actor: auth_requester_principal(&t_rev0, actor.clone())?,
            occurred_at_unix: now,
            reason: "clear rev0 before bootstrap".to_owned(),
            adjudication: clearance,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 2. set_tenant_safety_authorities fail-closed guards (tenant mismatch, prev rev,
    //    prev digest, prop digest, expired window, replayed approval_id, replayed auth_ref).
    let upd_wrong_tenant = make_auth_adj(
        t_other,
        "upd-wrong-tenant",
        1,
        digest_a,
        digest_b,
        board_a.clone(),
        now,
        now + 600,
        "sig-upd-wrong-tenant",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong tenant".to_owned(),
            adjudication: upd_wrong_tenant,
        }),
        Err(InventoryError::TenantMismatch)
    ));

    let upd_bad_rev = make_auth_adj(
        t.clone(),
        "upd-bad-rev",
        0,
        digest_a,
        digest_b,
        board_a.clone(),
        now,
        now + 600,
        "sig-upd-bad-rev",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "bad rev".to_owned(),
            adjudication: upd_bad_rev,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let upd_bad_prev = make_auth_adj(
        t.clone(),
        "upd-bad-prev",
        1,
        empty_digest,
        digest_b,
        board_a.clone(),
        now,
        now + 600,
        "sig-upd-bad-prev",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "bad prev".to_owned(),
            adjudication: upd_bad_prev,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let upd_bad_prop = make_auth_adj(
        t.clone(),
        "upd-bad-prop",
        1,
        digest_a,
        digest_a,
        board_a.clone(),
        now,
        now + 600,
        "sig-upd-bad-prop",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "bad prop".to_owned(),
            adjudication: upd_bad_prop,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let upd_expired = make_auth_adj(
        t.clone(),
        "upd-expired",
        1,
        digest_a,
        digest_b,
        board_a.clone(),
        now - 100,
        now - 5,
        "sig-upd-expired",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "expired".to_owned(),
            adjudication: upd_expired,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let upd_replay_id = make_auth_adj(
        t.clone(),
        "boot-valid",
        1,
        digest_a,
        digest_b,
        board_a.clone(),
        now,
        now + 600,
        "sig-upd-fresh-1",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay id".to_owned(),
            adjudication: upd_replay_id,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let upd_replay_sig = make_auth_adj(
        t.clone(),
        "upd-fresh-id",
        1,
        digest_a,
        digest_b,
        board_a,
        now,
        now + 600,
        "sig-boot-valid",
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_b,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay sig".to_owned(),
            adjudication: upd_replay_sig,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 3. latest_authenticated_snapshot read path (None and Some)
    let snap_asset = asset_id(94)?;
    assert!(
        store
            .latest_authenticated_snapshot(&t, &snap_asset)?
            .is_none()
    );
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: snap_asset.clone(),
        display_name: "Snap WS".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-snap-ws-1", now, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now,
    })?;
    let snap = sample_snapshot(
        t.clone(),
        snap_asset.clone(),
        "snap-auth-read-1",
        "2023-11-14T22:13:20Z",
        now,
        "linux",
        vec![],
    )?;
    let auth_snap = auth_snapshot(snap)?;
    store.ingest_snapshot(auth_snap)?;
    let fetched = store.latest_authenticated_snapshot(&t, &snap_asset)?;
    assert_eq!(
        fetched.as_ref().map(|s| s.snapshot().snapshot_id.as_str()),
        Some("snap-auth-read-1")
    );
    Ok(())
}

#[test]
fn persisted_safety_assertions_enforce_veto_retention_and_same_source_supersession() -> TestResult {
    let now = 1_797_100_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xB1)?;
    let owner = principal("chief-nurse@hospital.example")?;
    let monitor = principal("ha-monitor@hospital.example")?;
    let approver = principal("chief-biomed@hospital.example")?;
    let requester = principal("it-ops@hospital.example")?;
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "icu-infusion-pump-01".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-pump-01", now - 60, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone()]),
        owner.clone(),
        now,
    )?;
    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let init_req =
        profile_update_request(&store, profile, owner.clone(), now, Some(approver.clone()))?;
    store.upsert_safety_profile(init_req)?;

    // Unauthorized issuer is rejected fail-closed on ingest.
    let outsider_issuer = principal("rogue-sensor@hospital.example")?;
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: outsider_issuer,
            source_id: "rogue-source".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Reject nil tenant, expired, future-dated, and missing asset assertions on ingest.
    let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    assert_eq!(
        store.safety_assertions(&nil_t, &a1),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: asset_id(0xB2)?,
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 10,
            expires_at_unix: now,
        })?),
        Err(InventoryError::InvalidField {
            field: "safety_assertion.expires_at_unix",
            ..
        })
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
            expires_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 300,
        })?),
        Err(InventoryError::InvalidField {
            field: "safety_assertion.observed_at_unix",
            ..
        })
    ));

    // Ingest a persisted PatientInCare=Unsafe veto from bedside-sensor.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "bedside-sensor".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 300,
    })?)?;
    assert_eq!(store.safety_assertions(&t, &a1)?.len(), 1);

    let make_ov = || -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
        verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            override_id: next_override_ids().0,
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: approver.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 300,
            reason: "ICU pump maintenance".to_owned(),
        })
    };

    // Omitting the persisted veto from request.assertions MUST STILL BLOCK!
    let safe_assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    let blocked = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &safe_assertions,
        override_grant: Some(make_ov()?),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        blocked,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto,
        }
    );

    // Older assertion or same-timestamp weaker/shorter assertion for the same key is rejected,
    // while same-timestamp stronger, longer, or equivalent-with-fresh-evidence assertions succeed.
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 6,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Same-timestamp, same strictness (Unsafe), strictly shorter expiry -> rejected.
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 200,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Same-timestamp, same strictness (Unsafe), same expiry, distinct auth evidence ref -> allowed.
    let alt_verifier = test_verifier_context();
    store.ingest_safety_assertion(VerifiedSafetyAssertion::verify(
        SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        },
        "sig-safety-assertion-alt",
        &alt_verifier,
    )?)?;
    // Same-timestamp, same strictness (Unsafe), strictly longer expiry -> allowed.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "bedside-sensor".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 360,
    })?)?;
    // Same-timestamp upgrade from Safe to strictly stronger Unsafe EVEN with shorter expiry -> allowed.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "upgrade-sensor".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 500,
    })?)?;
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "upgrade-sensor".to_owned(),
        observed_at_unix: now - 5,
        expires_at_unix: now + 100,
    })?)?;
    // Supersede upgrade-sensor to Safe so it doesn't interfere with the PatientInCare assertions below.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "upgrade-sensor".to_owned(),
        observed_at_unix: now - 4,
        expires_at_unix: now + 300,
    })?)?;

    // Flood MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET + 8 distinct Safe assertions from monitor:
    // oldest Safe entries for that issuer are reclaimed within its per-issuer quota while the
    // active Unsafe veto from owner is NEVER evicted.
    for idx in 0..(MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET + 8) {
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: monitor.clone(),
            source_id: format!("flood-safe-{idx:04}"),
            observed_at_unix: now - 1,
            expires_at_unix: now + 300,
        })?)?;
    }
    assert_eq!(
        store.safety_assertions(&t, &a1)?.len(),
        MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET + 2
    );
    let still_blocked = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &safe_assertions,
        override_grant: Some(make_ov()?),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        still_blocked,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto,
        }
    );

    // Strictly newer verified Safe from the EXACT SAME (property, issuer, source_id) supersedes
    // the veto cleanly and unlocks authorization.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "bedside-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?)?;
    let allowed = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &safe_assertions,
        override_grant: Some(make_ov()?),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(allowed, SafetyDecision::Allow);

    // Also persist a PatientInCare veto on `a1` expiring at `now + 300` to test exact-boundary expiry.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "boundary-veto-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?)?;

    // Per-issuer quota (MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET) and global asset quota
    // (MAX_SAFETY_ASSERTIONS_PER_ASSET) both fail closed with LimitExceeded without evicting vetoes.
    let a3 = asset_id(0xB3)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "veto-saturated".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-sat", now - 60, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    let issuers_to_fill_asset =
        MAX_SAFETY_ASSERTIONS_PER_ASSET / MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET;
    let mut a3_issuers = Vec::new();
    for i in 0..=issuers_to_fill_asset {
        a3_issuers.push(principal(&format!("veto-issuer-{i:02}@hospital.example"))?);
    }
    let mut a3_profile = sample_profile(
        t.clone(),
        a3.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    for issuer_i in &a3_issuers {
        a3_profile
            .authorized_service_health_issuers
            .insert(issuer_i.clone());
    }
    let a3_req = profile_update_request(
        &store,
        a3_profile,
        owner.clone(),
        now,
        Some(approver.clone()),
    )?;
    store.upsert_safety_profile(a3_req)?;

    // Fill issuer 0 with MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET vetoes; one more hits per-issuer limit.
    for slot in 0..MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a3.clone(),
            property: SafetyProperty::ServiceHealth,
            value: if slot % 2 == 0 {
                SafetyValue::Unsafe
            } else {
                SafetyValue::Unknown
            },
            issuer: a3_issuers[0].clone(),
            source_id: format!("veto-i0-{slot:04}"),
            observed_at_unix: now - 1,
            expires_at_unix: now + 300,
        })?)?;
    }
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a3.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: a3_issuers[0].clone(),
            source_id: "issuer-overflow-src".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::LimitExceeded {
            limit: "asset.safety_assertions_per_issuer",
            ..
        })
    ));

    // Fill remaining issuers to saturate MAX_SAFETY_ASSERTIONS_PER_ASSET; an additional issuer
    // with zero prior entries hits the global per-asset limit.
    for (issuer_idx, issuer_p) in a3_issuers
        .iter()
        .enumerate()
        .take(issuers_to_fill_asset)
        .skip(1)
    {
        for slot in 0..MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
            store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a3.clone(),
                property: SafetyProperty::ServiceHealth,
                value: if (issuer_idx + slot) % 2 == 0 {
                    SafetyValue::Unsafe
                } else {
                    SafetyValue::Unknown
                },
                issuer: issuer_p.clone(),
                source_id: format!("veto-i{issuer_idx:02}-{slot:04}"),
                observed_at_unix: now - 1,
                expires_at_unix: now + 300,
            })?)?;
        }
    }
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a3.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: a3_issuers[issuers_to_fill_asset].clone(),
            source_id: "overflow-src".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::LimitExceeded {
            limit: "asset.safety_assertions",
            ..
        })
    ));

    // At the exact expiration boundary (`trusted_now == expires_at_unix`), expired assertions are
    // filtered from reads, omitted from safety evaluation, and reclaimed on next ingest.
    let exp_now = now + 300;
    clock.set(exp_now);
    assert!(store.safety_assertions(&t, &a3)?.is_empty());
    let fresh_safe_at_exp = full_safe_assertions(&t, &a1, &owner, &monitor, exp_now)?;
    let fresh_resv_at_exp = valid_redundancy_reservation(&t, &a1, "patch.apply", exp_now)?;
    let fresh_gates_at_exp = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", exp_now)?;
    let fresh_ov_at_exp = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        override_id: next_override_ids().0,
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester,
        approver,
        issued_at_unix: exp_now - 5,
        expires_at_unix: exp_now + 300,
        reason: "post-expiry maintenance".to_owned(),
    })?;
    let allowed_at_exp = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &fresh_safe_at_exp,
        override_grant: Some(fresh_ov_at_exp),
        redundancy_reservation: Some(&fresh_resv_at_exp),
        execution_gates: Some(&fresh_gates_at_exp),
    })?;
    assert_eq!(allowed_at_exp, SafetyDecision::Allow);

    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a3.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: a3_issuers[0].clone(),
        source_id: "post-expiry-src".to_owned(),
        observed_at_unix: exp_now,
        expires_at_unix: exp_now + 300,
    })?)?;
    assert_eq!(store.safety_assertions(&t, &a3)?.len(), 1);
    Ok(())
}

#[test]
fn one_shot_safety_override_consumption_prevents_replay_and_validates_ttl_core() -> TestResult {
    let now = 1_797_110_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xB4)?;
    let owner = principal("chief-nurse@hospital.example")?;
    let monitor = principal("ha-monitor@hospital.example")?;
    let approver = principal("chief-biomed@hospital.example")?;
    let requester = principal("it-ops@hospital.example")?;
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "icu-monitor-04".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-mon-04", now - 60, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone()]),
        owner.clone(),
        now,
    )?;
    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let init_req =
        profile_update_request(&store, profile, owner.clone(), now, Some(approver.clone()))?;
    store.upsert_safety_profile(init_req)?;

    // Unauthorized issuer is rejected fail-closed on ingest.
    let outsider_issuer = principal("rogue-sensor@hospital.example")?;
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: outsider_issuer,
            source_id: "rogue-source".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let safe_assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    let verifier = test_verifier_context();
    let make_named_ov = |override_id: &str, sig_ref: &str| {
        VerifiedSafetyOverride::verify(
            SafetyOverride {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                override_id: override_id.to_owned(),
                action_id: "patch.apply".to_owned(),
                management_path: ManagementPath::VendorApi,
                requester: requester.clone(),
                approver: approver.clone(),
                issued_at_unix: now - 10,
                expires_at_unix: now + 300,
                reason: "One-shot ICU maintenance".to_owned(),
            },
            sig_ref,
            &verifier,
        )
    };

    // Blocked evaluation (missing safe assertions) must NOT consume the override.
    let blocked = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &[],
        override_grant: Some(make_named_ov("ovr-single-1", "sig-oneshot-1")?),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert!(matches!(blocked, SafetyDecision::SafetyUnknown { .. }));

    // First successful evaluation consumes both override_id and auth_evidence_ref atomically.
    let allowed = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a1,
        requester: &auth_req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &safe_assertions,
        override_grant: Some(make_named_ov("ovr-single-1", "sig-oneshot-1")?),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(allowed, SafetyDecision::Allow);

    // Replaying the same override_id (even with a new auth_evidence_ref) fails with AdjudicationConflict.
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &safe_assertions,
            override_grant: Some(make_named_ov("ovr-single-1", "sig-oneshot-2")?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Replaying the same auth_evidence_ref (even with a new override_id) fails with AdjudicationConflict.
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &safe_assertions,
            override_grant: Some(make_named_ov("ovr-single-2", "sig-oneshot-1")?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Distinct override_id and distinct auth_evidence_ref succeeds.
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &safe_assertions,
            override_grant: Some(make_named_ov("ovr-single-3", "sig-oneshot-3")?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Allow
    );

    // Direct crate-internal verification of override_is_valid_core TTL ceiling guard.
    let base_facts = crate::safety::OverrideValidationFacts {
        tenant_matches: true,
        asset_matches: true,
        requester_matches: true,
        approver_distinct_from_requester: true,
        approver_authorized: true,
        action_matches: true,
        path_matches: true,
        issued_at_unix: now,
        expires_at_unix: now + MAX_OVERRIDE_TTL_SECS,
        now_unix: now,
    };
    assert!(crate::safety::override_is_valid_core(base_facts, true));
    let over_ttl = crate::safety::OverrideValidationFacts {
        expires_at_unix: now + MAX_OVERRIDE_TTL_SECS + 1,
        ..base_facts
    };
    assert!(!crate::safety::override_is_valid_core(over_ttl, true));

    // Advance past consumed override expiration and verify expired entries are pruned cleanly.
    let future = now + 400;
    clock.set(future);
    let future_assertions = full_safe_assertions(&t, &a1, &owner, &monitor, future)?;
    let future_gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", future)?;
    let future_resv = valid_redundancy_reservation(&t, &a1, "patch.apply", future)?;
    let future_ov = VerifiedSafetyOverride::verify(
        SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            override_id: "ovr-single-1".to_owned(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester,
            approver,
            issued_at_unix: future - 10,
            expires_at_unix: future + 300,
            reason: "Fresh window after previous expiration".to_owned(),
        },
        "sig-oneshot-1",
        &verifier,
    )?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &future_assertions,
            override_grant: Some(future_ov),
            redundancy_reservation: Some(&future_resv),
            execution_gates: Some(&future_gates),
        })?,
        SafetyDecision::Allow
    );
    const {
        assert!(MAX_CONSUMED_OVERRIDES_PER_TENANT >= 1);
    }
    Ok(())
}

#[test]
fn safety_witness_ports_authenticate_requester_execution_gates_and_redundancy_reservation()
-> TestResult {
    let now = 1_797_120_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let a1 = asset_id(0xB5)?;
    let a2 = asset_id(0xB6)?;
    let owner = principal("owner@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let approver = principal("approver@hospital.example")?;
    let req_p = principal("engineer@hospital.example")?;
    let other_p = principal("other@hospital.example")?;

    // 1. AuthenticatedRequester validation & verifier boundary.
    let accept_req = test_verifier_context();
    assert!(matches!(
        AuthenticatedRequester::authenticate(t.clone(), req_p.clone(), "BAD REF!", &accept_req),
        Err(InventoryError::InvalidField {
            field: "requester.auth_evidence_ref",
            ..
        })
    ));
    assert_eq!(
        AuthenticatedRequester::authenticate(nil_t.clone(), req_p.clone(), "req-1", &accept_req),
        Err(InventoryError::NilTenant)
    );
    assert_eq!(
        AuthenticatedRequester::authenticate(
            t.clone(),
            req_p.clone(),
            "req-1",
            &fail_closed_verifiers()
        ),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let auth_req =
        AuthenticatedRequester::authenticate(t.clone(), req_p.clone(), "req-1", &accept_req)?;
    assert_eq!(auth_req.tenant_id(), &t);
    assert_eq!(auth_req.principal(), &req_p);
    assert_eq!(auth_req.auth_evidence_ref(), "req-1");
    let auth_req_tb =
        AuthenticatedRequester::authenticate(t_b.clone(), req_p.clone(), "req-tb", &accept_req)?;

    // 2. VerifiedExecutionGates validation, TTL ceiling, and verifier boundary.
    let accept_gate = test_verifier_context();
    let base_exec = ExecutionGateAttestation {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        requester: req_p.clone(),
        action_id: "patch.apply".to_owned(),
        issued_at_unix: now,
        expires_at_unix: now + MAX_GATE_WITNESS_TTL_SECS,
    };
    assert!(matches!(
        VerifiedExecutionGates::verify(base_exec.clone(), "BAD!", &accept_gate),
        Err(InventoryError::InvalidField {
            field: "execution_gates.auth_evidence_ref",
            ..
        })
    ));
    assert_eq!(
        VerifiedExecutionGates::verify(
            ExecutionGateAttestation {
                tenant_id: nil_t.clone(),
                ..base_exec.clone()
            },
            "gate-1",
            &accept_gate,
        ),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        VerifiedExecutionGates::verify(
            ExecutionGateAttestation {
                action_id: "BAD ACTION".to_owned(),
                ..base_exec.clone()
            },
            "gate-1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "execution_gates.action_id",
            ..
        })
    ));
    assert!(matches!(
        VerifiedExecutionGates::verify(
            ExecutionGateAttestation {
                expires_at_unix: now,
                ..base_exec.clone()
            },
            "gate-1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "execution_gates.expires_at_unix",
            ..
        })
    ));
    assert!(matches!(
        VerifiedExecutionGates::verify(
            ExecutionGateAttestation {
                expires_at_unix: now + MAX_GATE_WITNESS_TTL_SECS + 1,
                ..base_exec.clone()
            },
            "gate-1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "execution_gates.expires_at_unix",
            ..
        })
    ));
    assert_eq!(
        VerifiedExecutionGates::verify(base_exec.clone(), "gate-1", &fail_closed_verifiers(),),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let exec_gates = VerifiedExecutionGates::verify(base_exec, "gate-exec-1", &accept_gate)?;
    assert_eq!(exec_gates.auth_evidence_ref(), "gate-exec-1");
    assert_eq!(exec_gates.attestation().action_id, "patch.apply");
    assert!(exec_gates.is_valid_for(&t, &a1, &req_p, "patch.apply", now));
    assert!(!exec_gates.is_valid_for(&t_b, &a1, &req_p, "patch.apply", now));
    assert!(!exec_gates.is_valid_for(&t, &a2, &req_p, "patch.apply", now));
    assert!(!exec_gates.is_valid_for(&t, &a1, &other_p, "patch.apply", now));
    assert!(!exec_gates.is_valid_for(&t, &a1, &req_p, "other.action", now));
    assert!(!exec_gates.is_valid_for(&t, &a1, &req_p, "patch.apply", now - 1));
    assert!(!exec_gates.is_valid_for(
        &t,
        &a1,
        &req_p,
        "patch.apply",
        now + MAX_GATE_WITNESS_TTL_SECS
    ));

    // 3. VerifiedRedundancyReservation validation, peer count >= 1, TTL ceiling, verifier boundary.
    let base_resv = RedundancyReservationAttestation {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        action_id: "patch.apply".to_owned(),
        reservation_id: "resv-1".to_owned(),
        healthy_peer_count: 1,
        issued_at_unix: now,
        expires_at_unix: now + MAX_GATE_WITNESS_TTL_SECS,
    };
    assert!(matches!(
        VerifiedRedundancyReservation::verify(base_resv.clone(), "BAD!", &accept_gate),
        Err(InventoryError::InvalidField {
            field: "redundancy_reservation.auth_evidence_ref",
            ..
        })
    ));
    assert_eq!(
        VerifiedRedundancyReservation::verify(
            RedundancyReservationAttestation {
                tenant_id: nil_t,
                ..base_resv.clone()
            },
            "gate-r1",
            &accept_gate,
        ),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        VerifiedRedundancyReservation::verify(
            RedundancyReservationAttestation {
                action_id: "BAD!".to_owned(),
                ..base_resv.clone()
            },
            "gate-r1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "redundancy_reservation.action_id",
            ..
        })
    ));
    assert!(matches!(
        VerifiedRedundancyReservation::verify(
            RedundancyReservationAttestation {
                reservation_id: "BAD!".to_owned(),
                ..base_resv.clone()
            },
            "gate-r1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "redundancy_reservation.reservation_id",
            ..
        })
    ));
    assert!(matches!(
        VerifiedRedundancyReservation::verify(
            RedundancyReservationAttestation {
                healthy_peer_count: 0,
                ..base_resv.clone()
            },
            "gate-r1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "redundancy_reservation.healthy_peer_count",
            ..
        })
    ));
    assert!(matches!(
        VerifiedRedundancyReservation::verify(
            RedundancyReservationAttestation {
                expires_at_unix: now + MAX_GATE_WITNESS_TTL_SECS + 1,
                ..base_resv.clone()
            },
            "gate-r1",
            &accept_gate,
        ),
        Err(InventoryError::InvalidField {
            field: "redundancy_reservation.expires_at_unix",
            ..
        })
    ));
    assert_eq!(
        VerifiedRedundancyReservation::verify(
            base_resv.clone(),
            "gate-r1",
            &fail_closed_verifiers(),
        ),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let resv = VerifiedRedundancyReservation::verify(base_resv, "gate-resv-1", &accept_gate)?;
    assert_eq!(resv.auth_evidence_ref(), "gate-resv-1");
    assert_eq!(resv.attestation().healthy_peer_count, 1);
    assert!(resv.is_valid_for(&t, &a1, "patch.apply", now));
    assert!(!resv.is_valid_for(&t_b, &a1, "patch.apply", now));
    assert!(!resv.is_valid_for(&t, &a2, "patch.apply", now));
    assert!(!resv.is_valid_for(&t, &a1, "other.action", now));
    assert!(!resv.is_valid_for(&t, &a1, "patch.apply", now - 1));
    assert!(!resv.is_valid_for(&t, &a1, "patch.apply", now + MAX_GATE_WITNESS_TTL_SECS));

    // 4. End-to-end repository checks: cross-tenant requester, missing execution gates (unprofiled & profiled), missing redundancy reservation.
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ha-node-1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-ha-1", now - 60, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    // Cross-tenant requester rejected even on unprofiled asset
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req_tb,
            action_id: "inventory.observe",
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::PassiveNetwork,
            assertions: &[],
            override_grant: None,
            redundancy_reservation: None,
            execution_gates: None,
        }),
        Err(InventoryError::TenantMismatch)
    );
    // Missing execution gates blocks unprofiled passive observation
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "inventory.observe",
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::PassiveNetwork,
            assertions: &[],
            override_grant: None,
            redundancy_reservation: None,
            execution_gates: None,
        })?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ExecutionGateUnsatisfied,
        }
    );

    // Profiled Standard asset without redundancy reservation blocks LastHealthyMemberProtected,
    // and without execution gates blocks ExecutionGateUnsatisfied.
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([approver.clone()]),
        owner.clone(),
        now,
    )?;
    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let init_req = profile_update_request(&store, profile, owner.clone(), now, Some(approver))?;
    store.upsert_safety_profile(init_req)?;
    let assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;

    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &assertions,
            override_grant: None,
            redundancy_reservation: None,
            execution_gates: Some(&exec_gates),
        })?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::LastHealthyMemberProtected,
        }
    );
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &assertions,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: None,
        })?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ExecutionGateUnsatisfied,
        }
    );
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &assertions,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&exec_gates),
        })?,
        SafetyDecision::Allow
    );
    Ok(())
}

#[test]
fn retired_asset_veto_blocks_merge_aged_veto_persists_and_unused_override_not_consumed()
-> TestResult {
    let now = 1_797_150_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let a_surv = asset_id(0xD5)?;
    let a_ret = asset_id(0xD6)?;
    let a_std = asset_id(0xD7)?;
    let owner = principal("owner@hospital.example")?;
    let monitor = principal("monitor@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let requester = principal("operator@hospital.example")?;
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let wrong_tenant_actor = auth_requester_principal(&t_b, requester.clone())?;

    store.provision_tenant(&t)?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        requester.clone(),
        now,
    )?;

    for (aid, ek) in [
        (&a_surv, "ek-veto-surv"),
        (&a_ret, "ek-veto-ret"),
        (&a_std, "ek-veto-std"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid.clone(),
            display_name: ek.to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, ek, now - 60, None)?],
            actor: auth_requester_principal(&t, owner.clone())?,
            observed_at_unix: now,
        })?;
    }

    // Cross-tenant AuthenticatedRequester fails closed across adjudication write paths.
    assert_eq!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_surv.clone(),
            retired_asset_ids: BTreeSet::from([a_ret.clone()]),
            carry_aliases: false,
            actor: wrong_tenant_actor.clone(),
            occurred_at_unix: now,
            reason: "cross-tenant actor".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::TenantMismatch)
    );
    let mut std_profile = sample_profile(
        t.clone(),
        a_std.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    std_profile.max_assertion_age_secs = 60;
    std_profile
        .authorized_override_approvers
        .insert(board.clone());
    std_profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    std_profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let wrong_tenant_std_adj = verify_profile_adjudication(
        &store,
        &std_profile,
        requester.clone(),
        board.clone(),
        "configure standard profile",
        now,
    )?;
    assert_eq!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: std_profile.clone(),
            actor: wrong_tenant_actor,
            occurred_at_unix: now,
            reason: "cross-tenant profile actor".to_owned(),
            adjudication: Some(wrong_tenant_std_adj),
        }),
        Err(InventoryError::TenantMismatch)
    );
    let std_adj = verify_profile_adjudication(
        &store,
        &std_profile,
        requester.clone(),
        board.clone(),
        "configure standard profile",
        now,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: std_profile,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now,
        reason: "configure standard profile".to_owned(),
        adjudication: Some(std_adj),
    })?;

    // 1. Unexpired safety veto on retired asset blocks merge; once expired, merge succeeds.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_ret.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: board.clone(),
        source_id: "bedside-veto".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 120,
    })?)?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_surv.clone(),
            retired_asset_ids: BTreeSet::from([a_ret.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, requester.clone())?,
            occurred_at_unix: now,
            reason: "merge while retired asset has active veto".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 2. Unused override on PassiveObserve or Standard asset is NOT consumed and remains reusable.
    let verifier = test_verifier_context();
    let make_unused_ov = || {
        VerifiedSafetyOverride::verify(
            SafetyOverride {
                tenant_id: t.clone(),
                asset_id: a_std.clone(),
                override_id: "ovr-unused-reusable".to_owned(),
                action_id: "patch.apply".to_owned(),
                management_path: ManagementPath::Agent,
                requester: requester.clone(),
                approver: board.clone(),
                issued_at_unix: now - 10,
                expires_at_unix: now + 600,
                reason: "pre-issued override".to_owned(),
            },
            "sig-unused-ovr-1",
            &verifier,
        )
    };
    let passive_gates = valid_execution_gates(&t, &a_std, &auth_req, "inventory.observe", now)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_std,
            requester: &auth_req,
            action_id: "inventory.observe",
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::PassiveNetwork,
            assertions: &[],
            override_grant: Some(make_unused_ov()?),
            redundancy_reservation: None,
            execution_gates: Some(&passive_gates),
        })?,
        SafetyDecision::Allow
    );
    let safe_std = full_safe_assertions(&t, &a_std, &owner, &monitor, now)?;
    let std_resv = valid_redundancy_reservation(&t, &a_std, "patch.apply", now)?;
    let std_gates = valid_execution_gates(&t, &a_std, &auth_req, "patch.apply", now)?;
    // Passing the same override again on Standard (non-passive-only) STILL succeeds and is NOT consumed.
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_std,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &safe_std,
            override_grant: Some(make_unused_ov()?),
            redundancy_reservation: Some(&std_resv),
            execution_gates: Some(&std_gates),
        })?,
        SafetyDecision::Allow
    );
    // Calling a second time with the exact same override_id still succeeds because Standard did not consume it.
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_std,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &safe_std,
            override_grant: Some(make_unused_ov()?),
            redundancy_reservation: Some(&std_resv),
            execution_gates: Some(&std_gates),
        })?,
        SafetyDecision::Allow
    );

    // 3. Aged but unexpired Unsafe veto (age > max_assertion_age_secs = 60, expires_at > trusted_now)
    //    MUST still veto evaluate_asset_safety AND survive capacity pruning.
    //    First verify that an unauthorized monitor cannot inject a PatientInCare assertion.
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_std.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: monitor.clone(),
            source_id: "unauth-bedside-veto".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 600,
        })?),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_std.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "aged-bedside-veto".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?)?;
    // Also keep a fresh Safe assertion from a different issuer (monitor) to verify
    // per-issuer pruning on owner never discards another issuer's entries.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_std.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor.clone(),
        source_id: "monitor-other-issuer-safe".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?)?;
    // Advance clock to exact a_ret veto expiry (now + 120) and verify exact-expiry boundary unblocks merge.
    clock.set(now + 120);
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_surv.clone(),
        retired_asset_ids: BTreeSet::from([a_ret]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now + 120,
        reason: "merge at exact retired veto expiry boundary".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert_eq!(merged.asset_id, a_surv);

    // Advance clock past a_std max_assertion_age_secs (60)
    let later = now + 200;
    clock.set(later);
    // Flood owner's per-issuer capacity with Safe entries to trigger aged-entry pruning
    for i in 0..(MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET + 4) {
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_std.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: format!("aged-prune-safe-{i:02}"),
            observed_at_unix: later,
            expires_at_unix: later + 300,
        })?)?;
    }
    assert!(
        store
            .safety_assertions(&t, &a_std)?
            .iter()
            .any(|stored| stored.assertion().source_id == "monitor-other-issuer-safe")
    );
    let fresh_safe_later = full_safe_assertions(&t, &a_std, &owner, &monitor, later)?;
    let fresh_resv_later = valid_redundancy_reservation(&t, &a_std, "patch.apply", later)?;
    let fresh_gates_later = valid_execution_gates(&t, &a_std, &auth_req, "patch.apply", later)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_std,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &fresh_safe_later,
            override_grant: None,
            redundancy_reservation: Some(&fresh_resv_later),
            execution_gates: Some(&fresh_gates_later),
        })?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto,
        }
    );
    Ok(())
}

#[test]
fn safety_assertion_ingest_lifecycle_idempotency_capacity_and_merge_mismatch_guards() -> TestResult
{
    let now = 1_797_110_000u64;
    let (clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_missing = tenant_b()?;
    let a_act = asset_id(0xE1)?;
    let a_q1 = asset_id(0xE2)?;
    let a_q2 = asset_id(0xE3)?;
    let a_ret = asset_id(0xE4)?;
    let a_surv = asset_id(0xE5)?;
    let requester = principal("operator@hospital.example")?;
    let owner = principal("owner@hospital.example")?;
    let board = principal("safety-board@hospital.example")?;
    let extra_issuer = principal("bms-telemetry@hospital.example")?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        requester.clone(),
        now,
    )?;

    for (aid, ek) in [
        (&a_act, "ek-cap-act"),
        (&a_q1, "ek-cap-q1"),
        (&a_q2, "ek-cap-q2"),
        (&a_ret, "ek-cap-ret"),
        (&a_surv, "ek-cap-surv"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid.clone(),
            display_name: ek.to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, ek, now - 60, None)?],
            actor: auth_requester_principal(&t, requester.clone())?,
            observed_at_unix: now,
        })?;
    }

    // Quarantine a_q1 and a_q2 via collision, retire a_ret into a_surv.
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xE6)?,
        display_name: "collision-e".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-cap-q1", now, None)?,
            auth_alias_for(&t, "ek-cap-q2", now, None)?,
        ],
        actor: auth_requester_principal(&t, requester.clone())?,
        observed_at_unix: now,
    })?;
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_surv.clone(),
        retired_asset_ids: BTreeSet::from([a_ret.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now,
        reason: "retire for ingest lifecycle test".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;

    // Configure a_act profile with an additional required source issuer and 60s max age.
    let mut extra_sources = BTreeMap::new();
    extra_sources.insert(
        "bms-sensor".to_owned(),
        additional_source_policy([extra_issuer.clone()], [SafetyProperty::ServiceHealth]),
    );
    let mut profile = sample_profile(
        t.clone(),
        a_act.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile.authorized_override_approvers.insert(board.clone());
    profile
        .authorized_service_health_issuers
        .insert(board.clone());
    profile.authorized_redundancy_issuers.insert(board.clone());
    profile.max_assertion_age_secs = 60;
    profile.required_additional_sources = extra_sources;
    let adj = verify_profile_adjudication(
        &store,
        &profile,
        requester.clone(),
        board.clone(),
        "bootstrap extra-source profile",
        now,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now,
        reason: "bootstrap extra-source profile".to_owned(),
        adjudication: Some(adj),
    })?;

    // 1. expires_at_unix <= observed_at_unix is rejected at verification time, and unknown tenant,
    //    quarantined, and retired assets fail closed at ingest.
    let accepting_verifier = test_verifier_context();
    assert!(matches!(
        VerifiedSafetyAssertion::verify(
            SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a_act.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: board.clone(),
                source_id: "bad-window".to_owned(),
                observed_at_unix: now,
                expires_at_unix: now,
            },
            "sig-safety-assertion-01",
            &accepting_verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_assertion.expires_at_unix",
            ..
        })
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t_missing,
            asset_id: a_act.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: board.clone(),
            source_id: "unknown-tenant".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_q1.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: board.clone(),
            source_id: "quarantined-target".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AssetQuarantined(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_ret.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: board.clone(),
            source_id: "retired-target".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        })?),
        Err(InventoryError::AssetInactive(_))
    ));

    // 2. Authorized required_additional_sources issuer succeeds, and exact duplicate replay is idempotent.
    let extra_assertion = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: extra_issuer,
        source_id: "bms-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(extra_assertion.clone())?;
    store.ingest_safety_assertion(extra_assertion)?;

    // 3. Saturate per-issuer fresh Safe entries to exercise oldest-safe eviction at per-issuer cap.
    for i in 0..=MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
        store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: board.clone(),
            source_id: format!("board-fresh-{i:02}"),
            observed_at_unix: now,
            expires_at_unix: now + 600,
        })?)?;
    }

    // 4. Saturate total asset cap across multiple issuers to exercise asset-level aged & oldest Safe eviction.
    let mut multi_issuers = Vec::new();
    for k in 0..8usize {
        let p = principal(&format!("mon-{k}@hospital.example"))?;
        multi_issuers.push(p);
    }
    let mut widened = sample_profile(
        t.clone(),
        a_act.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    widened.authorized_override_approvers.insert(board.clone());
    widened
        .authorized_service_health_issuers
        .insert(board.clone());
    widened.authorized_redundancy_issuers.insert(board.clone());
    widened.max_assertion_age_secs = 60;
    for p in &multi_issuers {
        widened.authorized_service_health_issuers.insert(p.clone());
    }
    let wide_adj = verify_profile_adjudication(
        &store,
        &widened,
        requester.clone(),
        board.clone(),
        "authorize multiple monitors for cap test",
        now,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: widened,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now,
        reason: "authorize multiple monitors for cap test".to_owned(),
        adjudication: Some(wide_adj),
    })?;
    // Ingest an unexpired aged Unsafe veto + an exact-boundary fresh Safe (age == max_age)
    // alongside aged Safe entries across monitors to saturate MAX_SAFETY_ASSERTIONS_PER_ASSET.
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Unsafe,
        issuer: board.clone(),
        source_id: "asset-cap-aged-veto".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 900,
    })?)?;
    for (m_idx, issuer) in multi_issuers.iter().enumerate() {
        for s_idx in 0..MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
            store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a_act.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: issuer.clone(),
                source_id: format!("m{m_idx}-s{s_idx:02}"),
                observed_at_unix: now,
                expires_at_unix: now + 900,
            })?)?;
        }
    }
    // At now + 60, record one exact-boundary Safe assertion (will have age == 60 == max_age at now + 120).
    // All existing Safe entries currently have age == 60 <= max_age, so asset-level aged pruning must
    // keep all 255 existing Safe entries (evicting only a single oldest Safe to admit m0-s00).
    clock.set(now + 60);
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: multi_issuers[0].clone(),
        source_id: "m0-s00".to_owned(),
        observed_at_unix: now + 60,
        expires_at_unix: now + 900,
    })?)?;
    assert_eq!(
        store.safety_assertions(&t, &a_act)?.len(),
        MAX_SAFETY_ASSERTIONS_PER_ASSET
    );
    // Advance clock to now + 120 (m0-s00 has age == 60 == max_age; all other Safe entries have age == 120 > 60)
    // and insert one more from a fresh issuer to trigger asset-level aged Safe pruning.
    clock.set(now + 120);
    let trigger_issuer = principal("trigger-mon@hospital.example")?;
    let mut widened2 = sample_profile(t.clone(), a_act.clone(), DeviceCriticality::Standard, owner);
    widened2.authorized_override_approvers.insert(board.clone());
    widened2
        .authorized_service_health_issuers
        .insert(board.clone());
    widened2.authorized_redundancy_issuers.insert(board.clone());
    widened2.max_assertion_age_secs = 60;
    for p in &multi_issuers {
        widened2.authorized_service_health_issuers.insert(p.clone());
    }
    widened2
        .authorized_service_health_issuers
        .insert(trigger_issuer.clone());
    let wide_adj2 = verify_profile_adjudication(
        &store,
        &widened2,
        requester.clone(),
        board.clone(),
        "authorize trigger monitor for asset-level cap test",
        now + 120,
    )?;
    store.upsert_safety_profile(SafetyProfileUpdateRequest {
        profile: widened2,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now + 120,
        reason: "authorize trigger monitor for asset-level cap test".to_owned(),
        adjudication: Some(wide_adj2),
    })?;
    store.ingest_safety_assertion(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: trigger_issuer,
        source_id: "post-age-trigger".to_owned(),
        observed_at_unix: now + 120,
        expires_at_unix: now + 900,
    })?)?;
    let retained_after_prune = store.safety_assertions(&t, &a_act)?;
    assert_eq!(retained_after_prune.len(), 3);
    assert!(
        retained_after_prune
            .iter()
            .any(|stored| stored.assertion().source_id == "asset-cap-aged-veto")
    );
    assert!(
        retained_after_prune
            .iter()
            .any(|stored| stored.assertion().source_id == "m0-s00")
    );
    assert!(
        retained_after_prune
            .iter()
            .any(|stored| stored.assertion().source_id == "post-age-trigger")
    );
    assert!(
        !retained_after_prune
            .iter()
            .any(|stored| stored.assertion().source_id == "m7-s31")
    );
    clock.set(now);

    // Exact MAX_ADJUDICATION_TTL_SECS boundary on VerifiedMergeAdjudication::verify must succeed.
    let accept_merge = test_verifier_context();
    let exact_ttl_merge = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            tenant_id: t.clone(),
            approval_id: "merge-exact-ttl".to_owned(),
            survivor_asset_id: a_q1.clone(),
            retired_asset_ids: BTreeSet::from([a_q2.clone()]),
            acknowledged_quarantined_assets: BTreeSet::from([a_q1.clone(), a_q2.clone()]),
            acknowledged_quarantine_peers: BTreeSet::from([a_q1.clone(), a_q2.clone()]),
            requested_by: requester.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
            justification: "exact max ttl boundary".to_owned(),
        },
        "sig-m-guard-exact-ttl",
        &accept_merge,
    )?;
    assert_eq!(
        exact_ttl_merge.adjudication().approval_id,
        "merge-exact-ttl"
    );
    let base_merge_adj = MergeAdjudication {
        tenant_id: t.clone(),
        approval_id: "merge-guard-1".to_owned(),
        survivor_asset_id: a_q1.clone(),
        retired_asset_ids: BTreeSet::from([a_q2.clone()]),
        acknowledged_quarantined_assets: BTreeSet::from([a_q1.clone(), a_q2.clone()]),
        acknowledged_quarantine_peers: BTreeSet::from([a_q1.clone(), a_q2.clone()]),
        requested_by: requester.clone(),
        approver: board.clone(),
        issued_at_unix: now,
        expires_at_unix: now + 300,
        justification: "merge mismatch guard".to_owned(),
    };
    let bad_cases = [
        MergeAdjudication {
            survivor_asset_id: a_act.clone(),
            ..base_merge_adj.clone()
        },
        MergeAdjudication {
            retired_asset_ids: BTreeSet::from([a_act.clone()]),
            ..base_merge_adj.clone()
        },
        MergeAdjudication {
            acknowledged_quarantined_assets: BTreeSet::from([a_q1.clone()]),
            ..base_merge_adj.clone()
        },
        MergeAdjudication {
            issued_at_unix: now - 600,
            expires_at_unix: now - 10,
            ..base_merge_adj.clone()
        },
    ];
    for (idx, bad_adj) in bad_cases.into_iter().enumerate() {
        let verified = VerifiedMergeAdjudication::verify(
            bad_adj,
            format!("sig-m-guard-{idx}"),
            &accept_merge,
        )?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_q1.clone(),
                retired_asset_ids: BTreeSet::from([a_q2.clone()]),
                carry_aliases: false,
                actor: auth_requester_principal(&t, requester.clone())?,
                occurred_at_unix: now,
                reason: "mismatch check".to_owned(),
                merge_adjudication: Some(verified),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }

    // 6. OpenGraph edge page budget rejects max_nodes < endpoints required for a single edge.
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "rel-edge-cap".to_owned(),
        kind: RelationshipKind::DependsOn,
        source: RelationshipEndpoint::Asset(a_act),
        target: RelationshipEndpoint::Asset(a_surv),
        evidence_refs: BTreeSet::from(["ev-edge-cap".to_owned()]),
        observed_at_unix: now,
    })?;
    assert!(matches!(
        store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 1,
                max_edges: 10,
            },
        ),
        Err(InventoryError::InvalidField {
            field: "opengraph_page.max_nodes",
            ..
        })
    ));
    Ok(())
}

#[test]
fn safety_assertion_ttl_ceiling_rejects_overlong_veto_and_expiry_leaves_unknown() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xE1)?;
    let owner = principal("owner-ttl@hospital.example")?;
    let monitor = principal("monitor-ttl@hospital.example")?;
    let board = principal("board-ttl@hospital.example")?;
    let requester = principal("operator-ttl@hospital.example")?;
    let now = 1_700_600_000;
    let (clock, mut store) = clocked_store(now);
    let verifier = test_verifier_context();

    // Exact MAX_SAFETY_ASSERTION_TTL_SECS is accepted; +1 second is rejected for Unsafe, Unknown, and Safe.
    assert_eq!(MAX_SAFETY_ASSERTION_TTL_SECS, 86_400);
    for value in [SafetyValue::Unsafe, SafetyValue::Unknown, SafetyValue::Safe] {
        let exact = VerifiedSafetyAssertion::verify(
            SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::ActiveUse,
                value,
                issuer: owner.clone(),
                source_id: "ttl-sensor".to_owned(),
                observed_at_unix: now,
                expires_at_unix: now + MAX_SAFETY_ASSERTION_TTL_SECS,
            },
            "sig-safety-assertion-01",
            &verifier,
        )?;
        assert_eq!(exact.assertion().expires_at_unix, now + 86_400);

        assert!(matches!(
            VerifiedSafetyAssertion::verify(
                SafetyAssertion {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    property: SafetyProperty::ActiveUse,
                    value,
                    issuer: owner.clone(),
                    source_id: "ttl-sensor".to_owned(),
                    observed_at_unix: now,
                    expires_at_unix: now + MAX_SAFETY_ASSERTION_TTL_SECS + 1,
                },
                "sig-safety-assertion-01",
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "safety_assertion.expires_at_unix",
                ..
            })
        ));
    }

    // Register asset with a Standard safety profile and ingest a bounded Unsafe veto.
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        owner.clone(),
        now,
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ttl-asset".to_owned(),
        hostname: Some("ttl-asset.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-ttl-01", now, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    let prof_req = profile_update_request(&store, profile, owner.clone(), now, Some(board))?;
    store.upsert_safety_profile(prof_req)?;

    let veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "bedside-veto".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(veto)?;

    // Supply fresh Safe readings for the OTHER three properties (not ActiveUse).
    let other_safe = |at: u64| -> Result<Vec<VerifiedSafetyAssertion>, Box<dyn std::error::Error>> {
        Ok(vec![
            verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::PatientInCare,
                value: SafetyValue::Safe,
                issuer: owner.clone(),
                source_id: "ehr-bed-feed".to_owned(),
                observed_at_unix: at,
                expires_at_unix: at + 300,
            })?,
            verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: monitor.clone(),
                source_id: "service-monitor".to_owned(),
                observed_at_unix: at,
                expires_at_unix: at + 300,
            })?,
            verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::Redundancy,
                value: SafetyValue::Safe,
                issuer: monitor.clone(),
                source_id: "ha-monitor".to_owned(),
                observed_at_unix: at,
                expires_at_unix: at + 300,
            })?,
        ])
    };

    let auth_req = auth_requester_principal(&t, requester)?;
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;

    // While live, the Unsafe veto explicitly blocks with ActiveUseVeto.
    let live_other = other_safe(now)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &live_other,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ActiveUseVeto,
        }
    );

    // Once the veto expires, expiry leaves ActiveUse UNKNOWN (never Safe) until fresh Safe evidence arrives.
    let after_expiry = now + 600;
    clock.set(after_expiry);
    let gates_after = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", after_expiry)?;
    let resv_after = valid_redundancy_reservation(&t, &a1, "patch.apply", after_expiry)?;
    let fresh_other = other_safe(after_expiry)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &fresh_other,
            override_grant: None,
            redundancy_reservation: Some(&resv_after),
            execution_gates: Some(&gates_after),
        })?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );
    Ok(())
}

#[test]
fn safety_assertion_clearance_adjudication_recovers_veto_without_implying_safe() -> TestResult {
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let a_act = asset_id(0xE2)?;
    let a_q1 = asset_id(0xE3)?;
    let a_q2 = asset_id(0xE4)?;
    let a_ret = asset_id(0xE5)?;
    let a_surv = asset_id(0xE6)?;
    let owner = principal("owner-clr@hospital.example")?;
    let monitor = principal("monitor-clr@hospital.example")?;
    let board = principal("board-clr@hospital.example")?;
    let outsider = principal("outsider-clr@hospital.example")?;
    let requester = principal("operator-clr@hospital.example")?;
    let now = 1_700_610_000;
    let (clock, mut store) = clocked_store(now);

    // 1. Structural & verifier validation on VerifiedSafetyAssertionClearanceAdjudication::verify.
    let accept = test_verifier_context();
    let reject = fail_closed_verifiers();
    let valid_adj = || SafetyAssertionClearanceAdjudication {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        approval_id: "clr-adj-001".to_owned(),
        property: SafetyProperty::ActiveUse,
        issuer: owner.clone(),
        source_id: "broken-sensor".to_owned(),
        expected_observed_at_unix: now,
        expected_value: SafetyValue::Unsafe,
        hazard_resolved_evidence_ref: "ticket-hazard-cleared-42".to_owned(),
        requested_by: requester.clone(),
        approver: board.clone(),
        issued_at_unix: now,
        expires_at_unix: now + 300,
        justification: "Hardware fault verified cleared on ward A".to_owned(),
    };
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(valid_adj(), "", &accept),
        Err(InventoryError::InvalidField {
            field: "safety_assertion_clearance_adjudication.auth_evidence_ref",
            ..
        })
    ));
    let mut nil_tenant = valid_adj();
    nil_tenant.tenant_id = TenantId::nil();
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            nil_tenant,
            "safety-adjudication-sig-nil",
            &accept,
        ),
        Err(InventoryError::NilTenant)
    ));
    let mut safe_target = valid_adj();
    safe_target.expected_value = SafetyValue::Safe;
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            safe_target,
            "safety-adjudication-sig-safe",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_assertion_clearance_adjudication.expected_value",
            ..
        })
    ));
    let mut empty_evidence = valid_adj();
    empty_evidence.hazard_resolved_evidence_ref = String::new();
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            empty_evidence,
            "safety-adjudication-sig-ev",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_assertion_clearance_adjudication.hazard_resolved_evidence_ref",
            ..
        })
    ));
    let mut overlong_ttl = valid_adj();
    overlong_ttl.expires_at_unix = now + MAX_ADJUDICATION_TTL_SECS + 1;
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            overlong_ttl,
            "safety-adjudication-sig-ttl",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "safety_assertion_clearance_adjudication.expires_at_unix",
            ..
        })
    ));
    let mut self_approved = valid_adj();
    self_approved.approver = requester.clone();
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            self_approved,
            "safety-adjudication-sig-self",
            &accept,
        ),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        VerifiedSafetyAssertionClearanceAdjudication::verify(
            valid_adj(),
            "safety-adjudication-sig-rej",
            &reject,
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));

    // 2. Setup active, quarantined, and retired assets + tenant authority board.
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        owner.clone(),
        now,
    )?;
    for (aid, name, key) in [
        (&a_act, "clr-active", "ek-clr-act"),
        (&a_q1, "clr-q1", "ek-clr-q1"),
        (&a_q2, "clr-q2", "ek-clr-q2"),
        (&a_ret, "clr-ret", "ek-clr-ret"),
        (&a_surv, "clr-surv", "ek-clr-surv"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid.clone(),
            display_name: name.to_owned(),
            hostname: Some(format!("{name}.hospital.example")),
            aliases: vec![auth_alias_for(&t, key, now, None)?],
            actor: auth_requester_principal(&t, owner.clone())?,
            observed_at_unix: now,
        })?;
    }
    let mut profile = sample_profile(
        t.clone(),
        a_act.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    store.upsert_safety_profile(profile_update_request(
        &store,
        profile,
        owner.clone(),
        now,
        Some(board.clone()),
    )?)?;
    // Ingest an Unsafe veto on a_act, a separate Unknown veto on a_act, and an Unknown veto on a_q1 before quarantine.
    let active_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "broken-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 3_600,
    })?;
    let secondary_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Unknown,
        issuer: monitor.clone(),
        source_id: "monitor-unknown".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 3_600,
    })?;
    let q1_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_q1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unknown,
        issuer: board.clone(),
        source_id: "q1-veto-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 3_600,
    })?;
    store.ingest_safety_assertion(active_veto.clone())?;
    store.ingest_safety_assertion(secondary_veto.clone())?;
    store.ingest_safety_assertion(q1_veto.clone())?;
    // Quarantine a_q1 & a_q2 and retire a_ret.
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xE7)?,
        display_name: "clr-collision".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-clr-q1", now, None)?,
            auth_alias_for(&t, "ek-clr-q2", now, None)?,
        ],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_surv,
        retired_asset_ids: BTreeSet::from([a_ret.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, requester.clone())?,
        occurred_at_unix: now,
        reason: "retire asset for clearance test".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let _ = store.drain_outbox(&t)?;

    // 3. Reject unauthorized, mismatched, inactive, wrong-tenant, and expired clearances.
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    // Non-authority approver
    let unauth_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_act,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "broken-sensor",
        now,
        SafetyValue::Unsafe,
        requester.clone(),
        outsider.clone(),
        "unauthorized approver",
        now,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: unauth_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Wrong actor (actor != requested_by)
    let wrong_actor_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_act,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "broken-sensor",
        now,
        SafetyValue::Unsafe,
        outsider,
        board.clone(),
        "different requester",
        now,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: wrong_actor_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Tenant mismatch on actor and on adjudication
    let wrong_tenant_adj = verify_safety_assertion_clearance_adjudication(
        &t_b,
        &a_act,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "broken-sensor",
        now,
        SafetyValue::Unsafe,
        requester.clone(),
        board.clone(),
        "wrong tenant",
        now,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: wrong_tenant_adj,
        }),
        Err(InventoryError::TenantMismatch)
    ));
    // Mismatched observed_at_unix and mismatched expected_value
    for (obs, val) in [(now - 1, SafetyValue::Unsafe), (now, SafetyValue::Unknown)] {
        let mismatch_adj = verify_safety_assertion_clearance_adjudication(
            &t,
            &a_act,
            SafetyProperty::ActiveUse,
            owner.clone(),
            "broken-sensor",
            obs,
            val,
            requester.clone(),
            board.clone(),
            "mismatch check",
            now,
        )?;
        assert!(matches!(
            store.clear_safety_assertion(ClearSafetyAssertionRequest {
                tenant_id: t.clone(),
                asset_id: a_act.clone(),
                actor: auth_req.clone(),
                occurred_at_unix: now,
                reason: "clear".to_owned(),
                adjudication: mismatch_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }
    // Missing assertion key
    let missing_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_act,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "nonexistent-source",
        now,
        SafetyValue::Unsafe,
        requester.clone(),
        board.clone(),
        "missing key",
        now,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: missing_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Inactive (retired) asset rejected
    let ret_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_ret,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "broken-sensor",
        now,
        SafetyValue::Unsafe,
        requester.clone(),
        board.clone(),
        "retired target",
        now,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_ret,
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: ret_adj,
        }),
        Err(InventoryError::AssetInactive(_))
    ));
    // Expired adjudication window rejected
    let expired_adj = VerifiedSafetyAssertionClearanceAdjudication::verify(
        SafetyAssertionClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            approval_id: "clr-adj-expired".to_owned(),
            property: SafetyProperty::ActiveUse,
            issuer: owner.clone(),
            source_id: "broken-sensor".to_owned(),
            expected_observed_at_unix: now,
            expected_value: SafetyValue::Unsafe,
            hazard_resolved_evidence_ref: "ticket-hazard-cleared-exp".to_owned(),
            requested_by: requester.clone(),
            approver: board.clone(),
            issued_at_unix: now - 300,
            expires_at_unix: now,
            justification: "expired approval".to_owned(),
        },
        "safety-adjudication-sig-expired",
        &accept,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now,
            reason: "clear".to_owned(),
            adjudication: expired_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 4. Authorized clearance removes ONLY the matched veto, records history + outbox, and blocks replay.
    let good_adj = VerifiedSafetyAssertionClearanceAdjudication::verify(
        SafetyAssertionClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            approval_id: "clr-adj-live-01".to_owned(),
            property: SafetyProperty::ActiveUse,
            issuer: owner.clone(),
            source_id: "broken-sensor".to_owned(),
            expected_observed_at_unix: now,
            expected_value: SafetyValue::Unsafe,
            hazard_resolved_evidence_ref: "ticket-hazard-cleared-99".to_owned(),
            requested_by: requester.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "Faulty sensor physically replaced and hazard verified cleared"
                .to_owned(),
        },
        "safety-adjudication-sig-live-01",
        &accept,
    )?;
    let removed = store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        actor: auth_req.clone(),
        occurred_at_unix: now,
        reason: "adjudicated veto recovery".to_owned(),
        adjudication: good_adj,
    })?;
    assert_eq!(removed, active_veto);
    assert_eq!(
        store.safety_assertions(&t, &a_act)?,
        vec![secondary_veto.clone()]
    );

    let history = store.identity_history(&t, &a_act)?;
    assert!(history.iter().any(|entry| {
        entry.action == IdentityHistoryAction::SafetyAssertionCleared
            && entry.detail.contains("ticket-hazard-cleared-99")
    }));
    let outbox = store.drain_outbox(&t)?;
    assert!(outbox.iter().any(|ev| {
        ev.kind == InventoryDomainEventKind::SafetyAssertionCleared
            && ev.asset_id.as_ref() == Some(&a_act)
            && ev.detail.contains("ticket-hazard-cleared-99")
    }));
    assert_eq!(
        IdentityHistoryAction::SafetyAssertionCleared.as_str(),
        "safety-assertion-cleared"
    );
    assert_eq!(
        InventoryDomainEventKind::SafetyAssertionCleared.as_str(),
        "safety_assertion.cleared"
    );

    // Re-ingest a fresh veto to verify both approval_id replay AND auth_evidence_ref replay fail closed.
    let reingested = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "broken-sensor".to_owned(),
        observed_at_unix: now + 10,
        expires_at_unix: now + 3_600,
    })?;
    clock.set(now + 10);
    store.ingest_safety_assertion(reingested)?;
    let replay_id = VerifiedSafetyAssertionClearanceAdjudication::verify(
        SafetyAssertionClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            approval_id: "clr-adj-live-01".to_owned(),
            property: SafetyProperty::ActiveUse,
            issuer: owner.clone(),
            source_id: "broken-sensor".to_owned(),
            expected_observed_at_unix: now + 10,
            expected_value: SafetyValue::Unsafe,
            hazard_resolved_evidence_ref: "ticket-hazard-cleared-100".to_owned(),
            requested_by: requester.clone(),
            approver: board.clone(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 310,
            justification: "replayed approval_id".to_owned(),
        },
        "safety-adjudication-sig-fresh-ref",
        &accept,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now + 10,
            reason: "replay approval_id".to_owned(),
            adjudication: replay_id,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let replay_sig = VerifiedSafetyAssertionClearanceAdjudication::verify(
        SafetyAssertionClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            approval_id: "clr-adj-fresh-id".to_owned(),
            property: SafetyProperty::ActiveUse,
            issuer: owner.clone(),
            source_id: "broken-sensor".to_owned(),
            expected_observed_at_unix: now + 10,
            expected_value: SafetyValue::Unsafe,
            hazard_resolved_evidence_ref: "ticket-hazard-cleared-101".to_owned(),
            requested_by: requester.clone(),
            approver: board.clone(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 310,
            justification: "replayed auth_evidence_ref".to_owned(),
        },
        "safety-adjudication-sig-live-01",
        &accept,
    )?;
    assert!(matches!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a_act.clone(),
            actor: auth_req.clone(),
            occurred_at_unix: now + 10,
            reason: "replay auth_evidence_ref".to_owned(),
            adjudication: replay_sig,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Clear both remaining vetoes on a_act, then verify clearance does NOT imply Safe until fresh Safe arrives.
    let clear_reingested = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_act,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "broken-sensor",
        now + 10,
        SafetyValue::Unsafe,
        requester.clone(),
        board.clone(),
        "clear second active veto",
        now + 10,
    )?;
    store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        actor: auth_req.clone(),
        occurred_at_unix: now + 10,
        reason: "clear second active veto".to_owned(),
        adjudication: clear_reingested,
    })?;
    let clear_secondary = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_act,
        SafetyProperty::ServiceHealth,
        monitor.clone(),
        "monitor-unknown",
        now,
        SafetyValue::Unknown,
        requester.clone(),
        board.clone(),
        "clear secondary unknown veto",
        now + 10,
    )?;
    store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t.clone(),
        asset_id: a_act.clone(),
        actor: auth_req.clone(),
        occurred_at_unix: now + 10,
        reason: "clear secondary unknown veto".to_owned(),
        adjudication: clear_secondary,
    })?;

    // Without a fresh ActiveUse=Safe reading, evaluation stays SafetyUnknown (clearance does NOT imply Safe).
    let gates = valid_execution_gates(&t, &a_act, &auth_req, "patch.apply", now + 10)?;
    let resv = valid_redundancy_reservation(&t, &a_act, "patch.apply", now + 10)?;
    let safe_all = full_safe_assertions(&t, &a_act, &owner, &monitor, now + 10)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_act,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &safe_all[1..],
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        }
    );
    // Once a fresh authorized ActiveUse=Safe assertion arrives, evaluation allows.
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a_act,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &safe_all,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Allow
    );

    // 5. Quarantined asset veto can also be cleared via governed adjudication.
    let clear_q1 = verify_safety_assertion_clearance_adjudication(
        &t,
        &a_q1,
        SafetyProperty::ActiveUse,
        board.clone(),
        "q1-veto-sensor",
        now,
        SafetyValue::Unknown,
        requester,
        board,
        "clear quarantined asset veto",
        now + 10,
    )?;
    let removed_q1 = store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t.clone(),
        asset_id: a_q1.clone(),
        actor: auth_req,
        occurred_at_unix: now + 10,
        reason: "clear quarantined veto".to_owned(),
        adjudication: clear_q1,
    })?;
    assert_eq!(removed_q1, q1_veto);
    assert!(store.safety_assertions(&t, &a_q1)?.is_empty());
    Ok(())
}

#[test]
fn additional_source_policy_enforces_permitted_properties_at_ingest_and_reconciliation()
-> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xE8)?;
    let owner = principal("owner-prop@hospital.example")?;
    let monitor = principal("monitor-prop@hospital.example")?;
    let bms = principal("bms-prop@hospital.example")?;
    let board = principal("board-prop@hospital.example")?;
    let requester = principal("operator-prop@hospital.example")?;
    let now = 1_700_620_000;
    let (_clock, mut store) = clocked_store(now);

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        owner.clone(),
        now,
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "prop-bound-asset".to_owned(),
        hostname: Some("prop-bound.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-prop-01", now, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;

    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    profile.required_additional_sources.insert(
        "bms-interlock".to_owned(),
        additional_source_policy([bms.clone()], [SafetyProperty::ServiceHealth]),
    );
    store.upsert_safety_profile(profile_update_request(
        &store,
        profile.clone(),
        owner.clone(),
        now,
        Some(board),
    )?)?;

    // Ingest rejects unpermitted property from the additional source issuer.
    let unpermitted = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::Redundancy,
        value: SafetyValue::Safe,
        issuer: bms.clone(),
        source_id: "bms-interlock".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(unpermitted.clone()),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Reconciliation ignores an unpermitted property from the additional source and fails closed.
    let auth_req = auth_requester_principal(&t, requester)?;
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;
    let mut with_wrong_prop = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    with_wrong_prop.push(unpermitted);
    assert_eq!(
        evaluate_profile_safety_with_assertions(
            &profile,
            &SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::Agent,
                assertions: &with_wrong_prop,
                override_grant: None,
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            },
            &with_wrong_prop,
            now,
        )?,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::AdditionalSourceUnverified,
        }
    );

    // Permitted property succeeds at both ingest and reconciliation.
    let permitted = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: bms,
        source_id: "bms-interlock".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?;
    store.ingest_safety_assertion(permitted)?;
    let core_safe = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &core_safe,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Allow
    );
    Ok(())
}

#[test]
fn assertion_is_fresh_core_enforces_strict_window_and_ttl_ceiling() {
    use crate::safety::assertion_is_fresh_core;

    let obs = 1_000_000;
    // Equal observed_at and expires_at is rejected even for an unexpired-looking veto.
    assert!(!assertion_is_fresh_core(
        true,
        true,
        SafetyValue::Unsafe,
        obs,
        obs,
        300,
        obs - 10,
    ));
    // Exact TTL ceiling succeeds for both Safe and Unsafe assertions.
    let max_exp = obs + MAX_SAFETY_ASSERTION_TTL_SECS;
    assert!(assertion_is_fresh_core(
        true,
        true,
        SafetyValue::Safe,
        obs,
        max_exp,
        300,
        obs + 10,
    ));
    assert!(assertion_is_fresh_core(
        true,
        true,
        SafetyValue::Unsafe,
        obs,
        max_exp,
        300,
        obs + 10,
    ));
    // Exceeding the TTL ceiling by 1 second is rejected (even when expires/observed == 1).
    assert!(!assertion_is_fresh_core(
        true,
        true,
        SafetyValue::Safe,
        obs,
        max_exp + 1,
        300,
        obs + 10,
    ));
    assert!(!assertion_is_fresh_core(
        true,
        true,
        SafetyValue::Unsafe,
        obs,
        max_exp + 1,
        300,
        obs + 10,
    ));
}

#[test]
fn superseded_safe_assertion_cannot_replay_after_veto_clearance() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xE9)?;
    let owner = principal("owner-wm-clear@hospital.example")?;
    let monitor = principal("monitor-wm-clear@hospital.example")?;
    let board = principal("board-wm-clear@hospital.example")?;
    let requester = principal("operator-wm-clear@hospital.example")?;
    let now = 1_700_630_000;
    let (clock, mut store) = clocked_store(now);

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        owner.clone(),
        now,
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "clinical-infusion-pump".to_owned(),
        hostname: Some("pump-wm.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-wm-clear-01", now, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;

    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalSupport,
        owner.clone(),
    );
    profile.authorized_override_approvers.insert(board.clone());
    profile.max_assertion_age_secs = 900;
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    store.upsert_safety_profile(profile_update_request(
        &store,
        profile,
        owner.clone(),
        now,
        Some(board.clone()),
    )?)?;

    // 1. Ingest initial Safe reading from (ActiveUse, owner, "clinical-owner").
    let old_safe = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(old_safe.clone())?;

    // 2. Supersede with an Unsafe veto from the exact same (property, issuer, source_id).
    clock.set(now + 5);
    let veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 5,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(veto.clone())?;

    // Re-ingesting the older Safe witness while veto is live fails.
    assert!(matches!(
        store.ingest_safety_assertion(old_safe.clone()),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 3. Clear the veto through governed adjudication.
    clock.set(now + 10);
    let auth_req = auth_requester_principal(&t, requester.clone())?;
    let clear_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a1,
        SafetyProperty::ActiveUse,
        owner.clone(),
        "clinical-owner",
        now + 5,
        SafetyValue::Unsafe,
        requester.clone(),
        board.clone(),
        "clear active-use veto after patient discharge",
        now + 10,
    )?;
    let removed = store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        actor: auth_req.clone(),
        occurred_at_unix: now + 10,
        reason: "patient discharged".to_owned(),
        adjudication: clear_adj,
    })?;
    assert_eq!(removed, veto);
    assert!(store.safety_assertions(&t, &a1)?.is_empty());

    // 4. After clearance, the older Safe witness (still within age and expiry bounds) MUST be
    //    rejected on both evaluation and re-ingestion, and MUST NOT consume an override grant.
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now + 10)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now + 10)?;
    let make_override = || {
        verify_test_override(SafetyOverride {
            override_id: "ovr-wm-clear-01".to_owned(),
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::Agent,
            requester: requester.clone(),
            approver: board.clone(),
            reason: "post-discharge maintenance".to_owned(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 300,
        })
    };
    let mut replay_assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now + 10)?;
    // Replace the fresh ActiveUse assertion with the older superseded Safe reading.
    replay_assertions[0] = old_safe.clone();
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &replay_assertions,
            override_grant: Some(make_override()?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(old_safe),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Replaying the exact cleared veto itself (observed_at_unix == cleared_at) is also rejected.
    assert!(matches!(
        store.ingest_safety_assertion(veto.clone()),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    replay_assertions[0] = veto;
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &replay_assertions,
            override_grant: Some(make_override()?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 5. A strictly newer authorized Safe reading succeeds and the previously unconsumed override
    //    (same override_id) is now accepted and consumed cleanly.
    let mut fresh_safe = full_safe_assertions(&t, &a1, &owner, &monitor, now + 10)?;
    fresh_safe[0] = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 10,
        expires_at_unix: now + 300,
    })?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &fresh_safe,
            override_grant: Some(make_override()?),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Allow
    );

    // 6. A second veto + clearance advances the clearance watermark monotonically.
    clock.set(now + 20);
    let second_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unknown,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 20,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(second_veto.clone())?;
    let clear_second = verify_safety_assertion_clearance_adjudication(
        &t,
        &a1,
        SafetyProperty::ActiveUse,
        owner,
        "clinical-owner",
        now + 20,
        SafetyValue::Unknown,
        requester,
        board,
        "clear second unknown veto",
        now + 20,
    )?;
    store.clear_safety_assertion(ClearSafetyAssertionRequest {
        tenant_id: t,
        asset_id: a1,
        actor: auth_req,
        occurred_at_unix: now + 20,
        reason: "sensor recalibrated".to_owned(),
        adjudication: clear_second,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(second_veto),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    Ok(())
}

#[test]
fn superseded_safe_assertion_cannot_replay_after_veto_expiry_and_intra_request_conflicts()
-> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xEA)?;
    let other_asset = asset_id(0xEB)?;
    let owner = principal("owner-wm-exp@hospital.example")?;
    let monitor = principal("monitor-wm-exp@hospital.example")?;
    let board = principal("board-wm-exp@hospital.example")?;
    let requester = principal("operator-wm-exp@hospital.example")?;
    let now = 1_700_640_000;
    let (clock, mut store) = clocked_store(now);

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        owner.clone(),
        now,
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ot-plc-controller".to_owned(),
        hostname: Some("plc-wm.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-wm-exp-01", now, None)?],
        actor: auth_requester_principal(&t, owner.clone())?,
        observed_at_unix: now,
    })?;

    let mut profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        owner.clone(),
    );
    profile.max_assertion_age_secs = 900;
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    store.upsert_safety_profile(profile_update_request(
        &store,
        profile,
        owner.clone(),
        now,
        Some(board),
    )?)?;

    // 1. Ingest Safe reading with long expiry, then supersede with a short-lived Unsafe veto.
    let old_safe = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 600,
    })?;
    store.ingest_safety_assertion(old_safe.clone())?;

    clock.set(now + 5);
    let short_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 5,
        expires_at_unix: now + 30,
    })?;
    store.ingest_safety_assertion(short_veto.clone())?;

    // Same-timestamp shorter expiry is rejected while longer expiry and exact duplicate succeed.
    let shorter_same_ts = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 5,
        expires_at_unix: now + 20,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(shorter_same_ts),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let extended_same_ts = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 5,
        expires_at_unix: now + 40,
    })?;
    store.ingest_safety_assertion(extended_same_ts.clone())?;
    store.ingest_safety_assertion(extended_same_ts)?;

    // 2. Advance past the veto's natural expiry (now + 45): the live veto is pruned, while
    //    old_safe (expires at now + 600) is still unexpired and within max_assertion_age_secs.
    clock.set(now + 45);
    assert!(store.safety_assertions(&t, &a1)?.is_empty());

    let auth_req = auth_requester_principal(&t, requester)?;
    let gates = valid_execution_gates(&t, &a1, &auth_req, "patch.apply", now + 45)?;
    let resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now + 45)?;
    let mut replay_eval = full_safe_assertions(&t, &a1, &owner, &monitor, now + 45)?;
    replay_eval[0] = old_safe.clone();

    // Both evaluation and re-ingestion MUST reject old_safe after veto natural expiry.
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &replay_eval,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.ingest_safety_assertion(old_safe),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Same-timestamp weakening (Unknown < Unsafe) after veto expiry is also rejected.
    let weaker_same_ts = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unknown,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 5,
        expires_at_unix: now + 600,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(weaker_same_ts.clone()),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    replay_eval[0] = weaker_same_ts;
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &replay_eval,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // 3. Intra-request supersession conflicts on an unpersisted key fail closed regardless of order.
    let mut req_base = full_safe_assertions(&t, &a1, &owner, &monitor, now + 45)?;
    req_base[0] = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    let intra_old = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor.clone(),
        source_id: "intra-probe".to_owned(),
        observed_at_unix: now + 40,
        expires_at_unix: now + 300,
    })?;
    let intra_new_veto = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Unsafe,
        issuer: monitor.clone(),
        source_id: "intra-probe".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    for pair in [
        [intra_old.clone(), intra_new_veto.clone()],
        [intra_new_veto, intra_old],
    ] {
        let mut combined = req_base.clone();
        combined.extend(pair);
        assert!(matches!(
            store.evaluate_asset_safety(SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::Agent,
                assertions: &combined,
                override_grant: None,
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }

    // Same-timestamp intra-request strictness conflict (Safe vs Unsafe) and shorter expiry conflict
    // must both fail closed regardless of input ordering.
    let intra_ts_safe = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor.clone(),
        source_id: "intra-same-ts".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    let intra_ts_unsafe = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Unsafe,
        issuer: monitor.clone(),
        source_id: "intra-same-ts".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    for pair in [
        [intra_ts_safe.clone(), intra_ts_unsafe.clone()],
        [intra_ts_unsafe, intra_ts_safe.clone()],
    ] {
        let mut same_ts_conflict = req_base.clone();
        same_ts_conflict.extend(pair);
        assert!(matches!(
            store.evaluate_asset_safety(SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::Agent,
                assertions: &same_ts_conflict,
                override_grant: None,
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }

    let intra_ts_longer = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor.clone(),
        source_id: "intra-same-ts".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 400,
    })?;
    for pair in [
        [intra_ts_safe.clone(), intra_ts_longer.clone()],
        [intra_ts_longer, intra_ts_safe],
    ] {
        let mut expiry_conflict = req_base.clone();
        expiry_conflict.extend(pair);
        assert!(matches!(
            store.evaluate_asset_safety(SafetyEvaluationRequest {
                tenant_id: &t,
                asset_id: &a1,
                requester: &auth_req,
                action_id: "patch.apply",
                intrusion: ActionIntrusion::Intrusive,
                target_selection: TargetSelection::NamedAsset,
                management_path: ManagementPath::Agent,
                assertions: &expiry_conflict,
                override_grant: None,
                redundancy_reservation: Some(&resv),
                execution_gates: Some(&gates),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }

    // Unrelated asset (same tenant, different asset) AND unrelated tenant (different tenant, same
    // asset) conflicting pairs in request.assertions do not interfere with a1's evaluation.
    let other_tenant = tenant_b()?;
    let unrelated_asset_a = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: other_asset.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "other-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?;
    let unrelated_asset_b = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: other_asset,
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "other-sensor".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    let unrelated_tenant_a = verify_test_assertion(SafetyAssertion {
        tenant_id: other_tenant.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner.clone(),
        source_id: "other-tenant-sensor".to_owned(),
        observed_at_unix: now,
        expires_at_unix: now + 300,
    })?;
    let unrelated_tenant_b = verify_test_assertion(SafetyAssertion {
        tenant_id: other_tenant,
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: owner.clone(),
        source_id: "other-tenant-sensor".to_owned(),
        observed_at_unix: now + 45,
        expires_at_unix: now + 300,
    })?;
    let mut with_unrelated = req_base;
    with_unrelated.push(unrelated_asset_a);
    with_unrelated.push(unrelated_asset_b);
    with_unrelated.push(unrelated_tenant_a);
    with_unrelated.push(unrelated_tenant_b);
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &auth_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &with_unrelated,
            override_grant: None,
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        })?,
        SafetyDecision::Allow
    );

    // 4. Watermark prunes cleanly once trusted clock reaches the maximum TTL horizon.
    let after_horizon = now + 5 + MAX_SAFETY_ASSERTION_TTL_SECS;
    clock.set(after_horizon);
    let post_horizon_safe = verify_test_assertion(SafetyAssertion {
        tenant_id: t,
        asset_id: a1,
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: owner,
        source_id: "clinical-owner".to_owned(),
        observed_at_unix: after_horizon,
        expires_at_unix: after_horizon + 300,
    })?;
    store.ingest_safety_assertion(post_horizon_safe)?;
    Ok(())
}

#[test]
fn safety_watermark_capacity_protects_veto_watermarks_and_reclaims_expired_safe_watermarks()
-> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xEC)?;
    let owner = principal("owner-wm-cap@hospital.example")?;
    let board = principal("board-wm-cap@hospital.example")?;
    let safe_issuer = principal("safe-wm-cap@hospital.example")?;
    let now = 1_700_650_000;
    let (clock, mut store) = clocked_store(now);

    let mut extra_issuers = Vec::new();
    for idx in 0..9 {
        extra_issuers.push(principal(&format!("issuer-wm-cap-{idx}@hospital.example"))?);
    }
    let mut authorities = BTreeSet::from([board.clone(), safe_issuer.clone()]);
    for iss in &extra_issuers {
        authorities.insert(iss.clone());
    }
    bootstrap_authorities(&mut store, &t, authorities, owner.clone(), now)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "capacity-bounded-asset".to_owned(),
        hostname: Some("cap-wm.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-wm-cap-01", now, None)?],
        actor: auth_requester_principal(&t, owner)?,
        observed_at_unix: now,
    })?;

    // 1. Per-issuer protected watermark saturation: 128 expired Unsafe vetoes (including Safe->Unsafe
    //    upgrades via record_ingested) cannot be evicted.
    let mut t_cur = now;
    for batch in 0..4 {
        clock.set(t_cur);
        for slot in 0..32 {
            let idx = batch * 32 + slot;
            if batch == 0 {
                let initial_safe = verify_test_assertion(SafetyAssertion {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    property: SafetyProperty::ActiveUse,
                    value: SafetyValue::Safe,
                    issuer: extra_issuers[0].clone(),
                    source_id: format!("veto-src-{idx:03}"),
                    observed_at_unix: t_cur,
                    expires_at_unix: t_cur + 5,
                })?;
                store.ingest_safety_assertion(initial_safe)?;
            }
            let veto = verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::ActiveUse,
                value: SafetyValue::Unsafe,
                issuer: extra_issuers[0].clone(),
                source_id: format!("veto-src-{idx:03}"),
                observed_at_unix: t_cur,
                expires_at_unix: t_cur + 5,
            })?;
            store.ingest_safety_assertion(veto)?;
        }
        t_cur += 10;
    }
    clock.set(t_cur);
    assert!(store.safety_assertions(&t, &a1)?.is_empty());

    let overflow_issuer = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: extra_issuers[0].clone(),
        source_id: "veto-src-128".to_owned(),
        observed_at_unix: t_cur,
        expires_at_unix: t_cur + 60,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(overflow_issuer),
        Err(InventoryError::LimitExceeded {
            limit: "asset.safety_assertion_watermarks_per_issuer",
            max: crate::MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET,
            found: 129,
        })
    ));

    // 2. Per-issuer unprotected Safe watermarks CAN be evicted once expired, even after receiving
    //    multiple Safe updates through record_ingested.
    for batch in 0..4 {
        clock.set(t_cur);
        for slot in 0..32 {
            let idx = batch * 32 + slot;
            let safe = verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: safe_issuer.clone(),
                source_id: format!("safe-src-{idx:03}"),
                observed_at_unix: t_cur,
                expires_at_unix: t_cur + 4,
            })?;
            store.ingest_safety_assertion(safe)?;
            let safe_update = verify_test_assertion(SafetyAssertion {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                property: SafetyProperty::ServiceHealth,
                value: SafetyValue::Safe,
                issuer: safe_issuer.clone(),
                source_id: format!("safe-src-{idx:03}"),
                observed_at_unix: t_cur,
                expires_at_unix: t_cur + 5,
            })?;
            store.ingest_safety_assertion(safe_update)?;
        }
        t_cur += 10;
    }
    clock.set(t_cur);
    let reclaimed_safe = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: safe_issuer.clone(),
        source_id: "safe-src-128".to_owned(),
        observed_at_unix: t_cur,
        expires_at_unix: t_cur + 5,
    })?;
    store.ingest_safety_assertion(reclaimed_safe)?;
    t_cur += 10;
    clock.set(t_cur);

    // 3. Asset-wide watermark capacity (1024): fill remaining 6 * 128 = 768 protected watermarks
    //    (total = 128 from extra_issuers[0] + 128 from safe_issuer + 768 from extra_issuers[1..7] = 1024).
    for iss in &extra_issuers[1..7] {
        for batch in 0..4 {
            clock.set(t_cur);
            for slot in 0..32 {
                let idx = batch * 32 + slot;
                let veto = verify_test_assertion(SafetyAssertion {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    property: SafetyProperty::ActiveUse,
                    value: SafetyValue::Unknown,
                    issuer: iss.clone(),
                    source_id: format!("veto-src-{idx:03}"),
                    observed_at_unix: t_cur,
                    expires_at_unix: t_cur + 5,
                })?;
                store.ingest_safety_assertion(veto)?;
            }
            t_cur += 10;
        }
    }
    clock.set(t_cur);
    // With expired unprotected Safe watermarks present on safe_issuer, an 8th issuer succeeds by
    // reclaiming one unprotected watermark at asset-wide capacity.
    let asset_reclaim = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a1.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Unsafe,
        issuer: extra_issuers[7].clone(),
        source_id: "reclaim-000".to_owned(),
        observed_at_unix: t_cur,
        expires_at_unix: t_cur + 5,
    })?;
    store.ingest_safety_assertion(asset_reclaim)?;

    // Now test pure protected asset-wide saturation on a fresh asset (8 issuers * 128 protected = 1024),
    // plus exact retention-horizon pruning boundary (retain_until_unix - 1 retained vs == pruned).
    let a2 = asset_id(0xED)?;
    let earliest_a2_obs = t_cur;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "protected-cap-asset".to_owned(),
        hostname: Some("cap-wm-2.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-wm-cap-02", t_cur, None)?],
        actor: auth_requester_principal(&t, board)?,
        observed_at_unix: t_cur,
    })?;
    for iss in &extra_issuers[0..8] {
        for batch in 0..4 {
            clock.set(t_cur);
            for slot in 0..32 {
                let idx = batch * 32 + slot;
                let veto = verify_test_assertion(SafetyAssertion {
                    tenant_id: t.clone(),
                    asset_id: a2.clone(),
                    property: SafetyProperty::ActiveUse,
                    value: SafetyValue::Unsafe,
                    issuer: iss.clone(),
                    source_id: format!("prot-{idx:03}"),
                    observed_at_unix: t_cur,
                    expires_at_unix: t_cur + 5,
                })?;
                store.ingest_safety_assertion(veto)?;
            }
            t_cur += 10;
        }
    }
    let a2_horizon = earliest_a2_obs + MAX_SAFETY_ASSERTION_TTL_SECS;
    clock.set(a2_horizon - 1);
    let overflow_asset = verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a2.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: extra_issuers[8].clone(),
        source_id: "prot-overflow".to_owned(),
        observed_at_unix: a2_horizon - 1,
        expires_at_unix: a2_horizon + 60,
    })?;
    assert!(matches!(
        store.ingest_safety_assertion(overflow_asset),
        Err(InventoryError::LimitExceeded {
            limit: "asset.safety_assertion_watermarks",
            max: crate::MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET,
            found: 1_025,
        })
    ));

    clock.set(a2_horizon);
    let post_horizon_asset = verify_test_assertion(SafetyAssertion {
        tenant_id: t,
        asset_id: a2,
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: extra_issuers[8].clone(),
        source_id: "prot-overflow".to_owned(),
        observed_at_unix: a2_horizon,
        expires_at_unix: a2_horizon + 60,
    })?;
    store.ingest_safety_assertion(post_horizon_asset)?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies fail-closed rejection on all twelve witness constructors plus builder/default-clock store contracts"
)]
fn verifier_context_fail_closed_builder_and_debug_contract() -> TestResult {
    let t = tenant_a()?;
    let a = asset_id(0xF1)?;
    let a_ret = asset_id(0xF2)?;
    let requester = principal("operator@hospital.example")?;
    let approver = principal("clinical-board@hospital.example")?;
    let now = 2_000_000_000_u64;

    let builder = crate::InventoryVerifierContext::builder();
    assert!(format!("{builder:?}").contains("InventoryVerifierContextBuilder"));
    let default_ctx = builder.build();
    let fail_closed = fail_closed_verifiers();
    assert!(format!("{fail_closed:?}").contains("InventoryVerifierContext"));
    assert!(format!("{default_ctx:?}").contains("InventoryVerifierContext"));

    let empty_auth_digest = canonical_safety_authorities_digest(&t, &BTreeSet::new())?;
    let next_auth_digest =
        canonical_safety_authorities_digest(&t, &BTreeSet::from([approver.clone()]))?;
    let profile = sample_profile(
        t.clone(),
        a.clone(),
        DeviceCriticality::Standard,
        requester.clone(),
    );
    let profile_digest = profile.canonical_digest()?;

    for ctx in [&fail_closed, &default_ctx] {
        assert_eq!(
            VerifiedExternalIdAlias::verify_authoritative(
                &t,
                raw_auth_alias("ek-fail-closed-01", now, None),
                "enroll-alias-proof-alpha",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        let snap = sample_snapshot(
            t.clone(),
            a.clone(),
            "snap-fail-closed",
            "2033-05-18T03:33:20Z",
            now,
            "linux",
            vec![],
        )?;
        assert_eq!(
            AuthenticatedSnapshot::authenticate_at(
                snap,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-cert-01".to_owned(),
                },
                ctx,
                now,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedSafetyProfileAdjudication::verify(
                SafetyProfileAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    approval_id: "adj-fc-profile".to_owned(),
                    previous_profile_revision: 0,
                    previous_profile_digest: None,
                    previous_criticality: DeviceCriticality::Unknown,
                    proposed_criticality: DeviceCriticality::Standard,
                    proposed_profile_digest: profile_digest,
                    requested_by: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "fail closed profile check".to_owned(),
                },
                "safety-adjudication-sig-fc-01",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedTenantSafetyAuthorityAdjudication::verify(
                TenantSafetyAuthorityAdjudication {
                    tenant_id: t.clone(),
                    approval_id: "adj-fc-auth".to_owned(),
                    previous_authorities_revision: 0,
                    previous_authorities_digest: empty_auth_digest,
                    proposed_authorities_digest: next_auth_digest,
                    requested_by: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "fail closed authority check".to_owned(),
                },
                "safety-adjudication-sig-fc-02",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedQuarantineClearanceAdjudication::verify(
                QuarantineClearanceAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    approval_id: "adj-fc-quar".to_owned(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    requested_by: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "fail closed quarantine check".to_owned(),
                },
                "safety-adjudication-sig-fc-03",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedMergeAdjudication::verify(
                MergeAdjudication {
                    tenant_id: t.clone(),
                    survivor_asset_id: a.clone(),
                    retired_asset_ids: BTreeSet::from([a_ret.clone()]),
                    approval_id: "adj-fc-merge".to_owned(),
                    acknowledged_quarantined_assets: BTreeSet::new(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    requested_by: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "fail closed merge check".to_owned(),
                },
                "safety-adjudication-sig-fc-04",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedSafetyAssertionClearanceAdjudication::verify(
                SafetyAssertionClearanceAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    approval_id: "adj-fc-clear".to_owned(),
                    property: SafetyProperty::ActiveUse,
                    issuer: approver.clone(),
                    source_id: "sensor-01".to_owned(),
                    expected_observed_at_unix: now,
                    expected_value: SafetyValue::Unsafe,
                    hazard_resolved_evidence_ref: "ticket-fc-01".to_owned(),
                    requested_by: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "fail closed assertion clear check".to_owned(),
                },
                "safety-adjudication-sig-fc-05",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            AuthenticatedRequester::authenticate(
                t.clone(),
                requester.clone(),
                "requester-session-fc",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedExecutionGates::verify(
                ExecutionGateAttestation {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    requester: requester.clone(),
                    action_id: "patch.apply".to_owned(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                },
                "gate-fc-exec",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedRedundancyReservation::verify(
                RedundancyReservationAttestation {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    action_id: "patch.apply".to_owned(),
                    reservation_id: "resv-fc-01".to_owned(),
                    healthy_peer_count: 1,
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                },
                "gate-fc-resv",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedSafetyAssertion::verify(
                SafetyAssertion {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    property: SafetyProperty::ActiveUse,
                    value: SafetyValue::Safe,
                    issuer: approver.clone(),
                    source_id: "sensor-01".to_owned(),
                    observed_at_unix: now,
                    expires_at_unix: now + 300,
                },
                "sig-fc-assert",
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            VerifiedSafetyOverride::verify(
                SafetyOverride {
                    tenant_id: t.clone(),
                    asset_id: a.clone(),
                    override_id: "ovr-fc-01".to_owned(),
                    action_id: "patch.apply".to_owned(),
                    management_path: ManagementPath::VendorApi,
                    requester: requester.clone(),
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    reason: "fail closed override check".to_owned(),
                },
                "sig-fc-override".to_owned(),
                ctx,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
    }

    // Exercise default-clock constructors and store.verifier_context() identity binding.
    let bound_ctx = build_test_verifier_context();
    let foreign_ctx = build_test_verifier_context();
    let mut store_default = InMemoryInventoryStore::new(bound_ctx.clone());
    store_default.provision_tenant(&t)?;
    let store_now = store_default.trusted_now_unix();
    let foreign_actor = AuthenticatedRequester::authenticate(
        t.clone(),
        requester.clone(),
        "requester-session-foreign",
        &foreign_ctx,
    )?;
    assert_eq!(
        store_default.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a.clone(),
            display_name: "default-store-asset".to_owned(),
            hostname: None,
            aliases: vec![weak_alias_for(&t, "mac", "aa:bb:cc:dd:ee:f1")?],
            actor: foreign_actor,
            observed_at_unix: store_now,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let bound_actor = AuthenticatedRequester::authenticate(
        t.clone(),
        requester.clone(),
        "requester-session-bound",
        store_default.verifier_context(),
    )?;
    assert!(matches!(
        store_default.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a.clone(),
            display_name: "default-store-asset".to_owned(),
            hostname: None,
            aliases: vec![weak_alias_for(&t, "mac", "aa:bb:cc:dd:ee:f1")?],
            actor: bound_actor,
            observed_at_unix: store_now,
        })?,
        CorrelationOutcome::WeakIdentifierOnlyNew { .. }
    ));

    let mut store_boot = InMemoryInventoryStore::new_with_bootstrap_authorities(
        BTreeSet::from([approver]),
        bound_ctx,
    );
    let boot_now = store_boot.trusted_now_unix();
    store_boot.provision_tenant(&t)?;
    let bound_actor_boot = AuthenticatedRequester::authenticate(
        t.clone(),
        requester,
        "requester-session-boot",
        store_boot.verifier_context(),
    )?;
    assert!(matches!(
        store_boot.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a,
            display_name: "boot-store-asset".to_owned(),
            hostname: None,
            aliases: vec![weak_alias_for(&t, "mac", "aa:bb:cc:dd:ee:f1")?],
            actor: bound_actor_boot,
            observed_at_unix: boot_now,
        })?,
        CorrelationOutcome::WeakIdentifierOnlyNew { .. }
    ));
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single comprehensive boundary matrix exercising foreign verifier rejection on every admission method and witness field"
)]
fn store_rejects_foreign_verifier_context_across_all_admission_boundaries() -> TestResult {
    let now = 2_000_000_000_u64;
    let (_clock, mut store) = clocked_store(now);
    let foreign = build_test_verifier_context();

    let t = tenant_a()?;
    let t_other = tenant_b()?;
    let a1 = asset_id(0xE1)?;
    let a2 = asset_id(0xE2)?;
    let a3 = asset_id(0xE3)?;
    let a_weak = asset_id(0xE4)?;
    let a_succ = asset_id(0xE5)?;
    let a_split = asset_id(0xE6)?;

    let root = platform_root_authority()?;
    let actor = principal("operator@hospital.example")?;
    let board = principal("clinical-board@hospital.example")?;
    let sensor = principal("bedside-sensor@hospital.example")?;

    let foreign_actor = |tid: &TenantId,
                         p: &PrincipalId|
     -> Result<AuthenticatedRequester, Box<dyn std::error::Error>> {
        Ok(AuthenticatedRequester::authenticate(
            tid.clone(),
            p.clone(),
            "requester-session-foreign",
            &foreign,
        )?)
    };

    // 1. provision_tenant_with_safety_authorities: foreign actor AND foreign adjudication.
    let authorities = BTreeSet::from([board.clone()]);
    let empty_digest = canonical_safety_authorities_digest(&t, &BTreeSet::new())?;
    let target_digest = canonical_safety_authorities_digest(&t, &authorities)?;
    let make_prov_adj = |ctx: &InventoryVerifierContext, id: &str, sig: &str| {
        VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id: t.clone(),
                approval_id: id.to_owned(),
                previous_authorities_revision: 0,
                previous_authorities_digest: empty_digest,
                proposed_authorities_digest: target_digest,
                requested_by: actor.clone(),
                approver: root.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "bootstrap authorities".to_owned(),
            },
            sig,
            ctx,
        )
    };
    assert_eq!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: authorities.clone(),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor".to_owned(),
            adjudication: make_prov_adj(&TEST_VERIFIER_CONTEXT, "adj-prov-1", "sig-prov-1")?,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    assert_eq!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: authorities.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign adjudication".to_owned(),
            adjudication: make_prov_adj(&foreign, "adj-prov-2", "sig-prov-2")?,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: t.clone(),
        authorities: authorities.clone(),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "valid provision".to_owned(),
        adjudication: make_prov_adj(&TEST_VERIFIER_CONTEXT, "adj-prov-3", "sig-prov-3")?,
    })?;

    // 2. correlate_or_register_asset: foreign actor, foreign authoritative alias, cross-tenant
    // actor mismatch, and weak alias admission.
    assert_eq!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "foreign-actor-asset".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-bound-01", now, None)?],
            actor: foreign_actor(&t, &actor)?,
            observed_at_unix: now,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_auth_alias = VerifiedExternalIdAlias::verify_authoritative(
        &t,
        raw_auth_alias("ek-foreign-01", now, None),
        "enroll-alias-proof-alpha",
        &foreign,
    )?;
    assert_eq!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "foreign-alias-asset".to_owned(),
            hostname: None,
            aliases: vec![foreign_auth_alias],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    assert_eq!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "cross-tenant-actor".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-bound-01", now, None)?],
            actor: auth_requester_principal(&t_other, actor.clone())?,
            observed_at_unix: now,
        }),
        Err(InventoryError::TenantMismatch)
    );
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_weak,
            display_name: "weak-alias-asset".to_owned(),
            hostname: None,
            aliases: vec![weak_alias_for(&t, "mac", "aa:bb:cc:dd:ee:01")?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?,
        CorrelationOutcome::WeakIdentifierOnlyNew { .. }
    ));

    // Register real assets a1, a2, a3 cleanly with bound witnesses.
    let a1_alias_move = auth_alias_for(&t, "ek-bound-a1-move", now, None)?;
    let a1_alias_move_key = a1_alias_move.alias().collision_key();
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "asset-a1".to_owned(),
        hostname: Some("a1.hospital.example".to_owned()),
        aliases: vec![
            auth_alias_for(&t, "ek-bound-a1-keep", now, None)?,
            a1_alias_move,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "asset-a2".to_owned(),
        hostname: Some("a2.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-bound-a2", now, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "asset-a3".to_owned(),
        hostname: Some("a3.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-bound-a3", now, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;

    // 3. reconcile_lifecycle_event: foreign actor AND foreign successor authoritative alias.
    assert_eq!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a3.clone(),
            successor_asset_id: a_succ.clone(),
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "asset-a3-reimaged".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias_for(&t, "ek-bound-succ-1", now, None)?],
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor lifecycle".to_owned(),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_succ_alias = VerifiedExternalIdAlias::verify_authoritative(
        &t,
        raw_auth_alias("ek-foreign-succ", now, None),
        "enroll-alias-proof-alpha",
        &foreign,
    )?;
    assert_eq!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a3,
            successor_asset_id: a_succ,
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "asset-a3-reimaged".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![foreign_succ_alias],
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign alias lifecycle".to_owned(),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 4. adjudicate_merge: foreign actor, foreign merge_adjudication, and foreign
    // safety_reconciliation adjudication.
    assert_eq!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor merge".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_merge_adj = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            approval_id: "adj-foreign-merge".to_owned(),
            acknowledged_quarantined_assets: BTreeSet::new(),
            acknowledged_quarantine_peers: BTreeSet::new(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign merge adjudication".to_owned(),
        },
        "sig-foreign-merge",
        &foreign,
    )?;
    assert_eq!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign merge witness".to_owned(),
            merge_adjudication: Some(foreign_merge_adj),
            safety_reconciliation: None,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let merge_profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let foreign_merge_profile_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-foreign-merge-prof".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: merge_profile.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign merge profile adj".to_owned(),
        },
        "sig-foreign-merge-prof",
        &foreign,
    )?;
    assert_eq!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign safety reconciliation witness".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: merge_profile.clone(),
                adjudications: vec![foreign_merge_profile_adj],
            }),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 5. adjudicate_split: foreign actor.
    assert_eq!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a1.clone(),
            new_asset_id: a_split,
            new_display_name: "split-child".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([a1_alias_move_key]),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor split".to_owned(),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 6. clear_quarantine: foreign actor AND foreign adjudication.
    let valid_q_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a1,
        BTreeSet::new(),
        actor.clone(),
        board.clone(),
        "valid clearance witness",
        now,
    )?;
    assert_eq!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor quarantine".to_owned(),
            adjudication: valid_q_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_q_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-foreign-quar".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::new(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign quarantine adjudication".to_owned(),
        },
        "sig-foreign-quar",
        &foreign,
    )?;
    assert_eq!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign adj quarantine".to_owned(),
            adjudication: foreign_q_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 7. ingest_snapshot: foreign snapshot.
    let foreign_snap = AuthenticatedSnapshot::authenticate_at(
        sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-foreign-01",
            "2033-05-18T03:33:20Z",
            now,
            "linux",
            vec![],
        )?,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-foreign-01".to_owned(),
        },
        &foreign,
        now,
    )?;
    assert_eq!(
        store.ingest_snapshot(foreign_snap),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 8. set_tenant_safety_authorities: foreign actor AND foreign adjudication.
    let next_auths = BTreeSet::from([board.clone(), sensor.clone()]);
    let valid_rot_adj = verify_authority_adjudication(
        &store,
        &t,
        &next_auths,
        actor.clone(),
        board.clone(),
        "valid rotation",
        now,
    )?;
    assert_eq!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: next_auths.clone(),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor rotate".to_owned(),
            adjudication: valid_rot_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_rot_adj = VerifiedTenantSafetyAuthorityAdjudication::verify(
        TenantSafetyAuthorityAdjudication {
            tenant_id: t.clone(),
            approval_id: "adj-foreign-rot".to_owned(),
            previous_authorities_revision: store.tenant_safety_authorities_revision(&t)?,
            previous_authorities_digest: canonical_safety_authorities_digest(&t, &authorities)?,
            proposed_authorities_digest: canonical_safety_authorities_digest(&t, &next_auths)?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign rotation".to_owned(),
        },
        "sig-foreign-rot",
        &foreign,
    )?;
    assert_eq!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: next_auths,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign adj rotate".to_owned(),
            adjudication: foreign_rot_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 9. upsert_safety_profile: foreign actor AND foreign adjudication.
    let valid_prof_adj = verify_profile_adjudication(
        &store,
        &merge_profile,
        actor.clone(),
        board.clone(),
        "valid profile adj",
        now,
    )?;
    assert_eq!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: merge_profile.clone(),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor profile".to_owned(),
            adjudication: Some(valid_prof_adj),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_prof_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-foreign-prof".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: merge_profile.canonical_digest()?,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign profile adj".to_owned(),
        },
        "sig-foreign-prof",
        &foreign,
    )?;
    assert_eq!(
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: merge_profile,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign adj profile".to_owned(),
            adjudication: Some(foreign_prof_adj),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // Upsert a valid profile on a1 so assertion / evaluation checks reach witness gates cleanly.
    let mut live_profile = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        sensor.clone(),
    );
    live_profile
        .authorized_override_approvers
        .insert(board.clone());
    live_profile
        .authorized_service_health_issuers
        .insert(sensor.clone());
    live_profile
        .authorized_redundancy_issuers
        .insert(sensor.clone());
    store.upsert_safety_profile(profile_update_request(
        &store,
        live_profile,
        actor.clone(),
        now,
        Some(board.clone()),
    )?)?;

    // 10. ingest_safety_assertion: foreign assertion.
    let foreign_assertion = VerifiedSafetyAssertion::verify(
        SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: sensor.clone(),
            source_id: "sensor-foreign".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        },
        "sig-foreign-assert",
        &foreign,
    )?;
    assert_eq!(
        store.ingest_safety_assertion(foreign_assertion),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 11. clear_safety_assertion: foreign actor AND foreign adjudication.
    let valid_clear_adj = verify_safety_assertion_clearance_adjudication(
        &t,
        &a1,
        SafetyProperty::ActiveUse,
        sensor.clone(),
        "sensor-01",
        now,
        SafetyValue::Unsafe,
        actor.clone(),
        board.clone(),
        "valid clear",
        now,
    )?;
    assert_eq!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: foreign_actor(&t, &actor)?,
            occurred_at_unix: now,
            reason: "foreign actor clear".to_owned(),
            adjudication: valid_clear_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    let foreign_clear_adj = VerifiedSafetyAssertionClearanceAdjudication::verify(
        SafetyAssertionClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "adj-foreign-clear".to_owned(),
            property: SafetyProperty::ActiveUse,
            issuer: sensor.clone(),
            source_id: "sensor-01".to_owned(),
            expected_observed_at_unix: now,
            expected_value: SafetyValue::Unsafe,
            hazard_resolved_evidence_ref: "ticket-foreign-clear".to_owned(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "foreign clear".to_owned(),
        },
        "sig-foreign-clear",
        &foreign,
    )?;
    assert_eq!(
        store.clear_safety_assertion(ClearSafetyAssertionRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "foreign adj clear".to_owned(),
            adjudication: foreign_clear_adj,
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 12. evaluate_asset_safety: foreign requester, foreign inline assertion, foreign override,
    // foreign redundancy reservation, and foreign execution gates.
    let valid_req = auth_requester_principal(&t, actor.clone())?;
    let valid_gates = valid_execution_gates(&t, &a1, &valid_req, "patch.apply", now)?;
    let valid_resv = valid_redundancy_reservation(&t, &a1, "patch.apply", now)?;
    let foreign_req = foreign_actor(&t, &actor)?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &foreign_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &[],
            override_grant: None,
            redundancy_reservation: Some(&valid_resv),
            execution_gates: Some(&valid_gates),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    let foreign_eval_assertion = VerifiedSafetyAssertion::verify(
        SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: sensor,
            source_id: "sensor-eval-foreign".to_owned(),
            observed_at_unix: now,
            expires_at_unix: now + 300,
        },
        "sig-foreign-eval-assert",
        &foreign,
    )?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &valid_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &[foreign_eval_assertion],
            override_grant: None,
            redundancy_reservation: Some(&valid_resv),
            execution_gates: Some(&valid_gates),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    let foreign_override = VerifiedSafetyOverride::verify(
        SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            override_id: "ovr-foreign-01".to_owned(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: actor.clone(),
            approver: board,
            issued_at_unix: now,
            expires_at_unix: now + 300,
            reason: "foreign override".to_owned(),
        },
        "sig-foreign-ovr".to_owned(),
        &foreign,
    )?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &valid_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &[],
            override_grant: Some(foreign_override),
            redundancy_reservation: Some(&valid_resv),
            execution_gates: Some(&valid_gates),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    let foreign_resv = VerifiedRedundancyReservation::verify(
        RedundancyReservationAttestation {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            reservation_id: "resv-foreign-01".to_owned(),
            healthy_peer_count: 2,
            issued_at_unix: now,
            expires_at_unix: now + 300,
        },
        "gate-foreign-resv",
        &foreign,
    )?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &valid_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &[],
            override_grant: None,
            redundancy_reservation: Some(&foreign_resv),
            execution_gates: Some(&valid_gates),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );

    let foreign_gates = VerifiedExecutionGates::verify(
        ExecutionGateAttestation {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            requester: actor,
            action_id: "patch.apply".to_owned(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
        },
        "gate-foreign-exec",
        &foreign,
    )?;
    assert_eq!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &valid_req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &[],
            override_grant: None,
            redundancy_reservation: Some(&valid_resv),
            execution_gates: Some(&foreign_gates),
        }),
        Err(InventoryError::UnauthenticatedIngest)
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end separation matrix covering all additional-source ActiveUse and PatientInCare override-approver branches"
)]
fn additional_source_active_use_and_patient_in_care_enforce_override_approver_separation()
-> TestResult {
    let now = 2_000_000_000_u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_other = tenant_b()?;
    let a = asset_id(0xD1)?;
    let a_other = asset_id(0xD2)?;

    let requester_id = principal("operator@hospital.example")?;
    let approver = principal("chief-approver@hospital.example")?;
    let nurse = principal("icu-nurse@hospital.example")?;
    let biomed = principal("biomed-engineer@hospital.example")?;
    let monitor = principal("ha-monitor@hospital.example")?;
    let owner = principal("clinical-owner@hospital.example")?;
    let board = principal("safety-board@hospital.example")?;

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        requester_id.clone(),
        now,
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a.clone(),
        display_name: "icu-infusion-pump".to_owned(),
        hostname: Some("pump-01.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-pump-sep-01", now, None)?],
        actor: auth_requester_principal(&t, requester_id.clone())?,
        observed_at_unix: now,
    })?;

    let mut profile = sample_profile(
        t.clone(),
        a.clone(),
        DeviceCriticality::ClinicalLifeCritical,
        owner.clone(),
    );
    profile
        .authorized_override_approvers
        .insert(approver.clone());
    profile
        .authorized_service_health_issuers
        .insert(monitor.clone());
    profile
        .authorized_redundancy_issuers
        .insert(monitor.clone());
    profile.required_additional_sources.insert(
        "bedside-census".to_owned(),
        additional_source_policy(
            [approver.clone(), nurse.clone()],
            [SafetyProperty::PatientInCare],
        ),
    );
    profile.required_additional_sources.insert(
        "pump-activity".to_owned(),
        additional_source_policy(
            [approver.clone(), biomed.clone()],
            [SafetyProperty::ActiveUse],
        ),
    );
    profile.required_additional_sources.insert(
        "ha-telemetry".to_owned(),
        additional_source_policy(
            [approver.clone(), monitor.clone()],
            [SafetyProperty::ServiceHealth, SafetyProperty::Redundancy],
        ),
    );
    store.upsert_safety_profile(profile_update_request(
        &store,
        profile.clone(),
        requester_id.clone(),
        now,
        Some(board),
    )?)?;

    let req = auth_requester_principal(&t, requester_id.clone())?;
    let gates = valid_execution_gates(&t, &a, &req, "patch.apply", now)?;
    let resv = valid_redundancy_reservation(&t, &a, "patch.apply", now)?;

    let make_override =
        |override_id: &str| -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
            verify_test_override(SafetyOverride {
                tenant_id: t.clone(),
                asset_id: a.clone(),
                override_id: override_id.to_owned(),
                action_id: "patch.apply".to_owned(),
                management_path: ManagementPath::VendorApi,
                requester: requester_id.clone(),
                approver: approver.clone(),
                issued_at_unix: now - 30,
                expires_at_unix: now + 300,
                reason: "emergency clinical maintenance window".to_owned(),
            })
        };
    let make_assertion = |source_id: &str,
                          property: SafetyProperty,
                          value: SafetyValue,
                          issuer: &PrincipalId|
     -> Result<VerifiedSafetyAssertion, Box<dyn std::error::Error>> {
        verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            property,
            value,
            issuer: issuer.clone(),
            source_id: source_id.to_owned(),
            observed_at_unix: now - 10,
            expires_at_unix: now + 300,
        })
    };

    // Case A: approver issues bedside-census PatientInCare::Safe -> OverrideScopeMismatch &
    // override_id "ovr-sep-shared" is NOT consumed.
    let mut assertions_a = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_a.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &approver,
    )?);
    assertions_a.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &biomed,
    )?);
    assertions_a.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_a = make_override("ovr-sep-shared")?;
    assert!(!ovr_a.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_a,
        now,
    ));
    let dec_a = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_a,
        override_grant: Some(ovr_a),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_a,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch
        }
    );

    // Case B: approver issues pump-activity ActiveUse::Safe -> OverrideScopeMismatch.
    let mut assertions_b = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_b.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &nurse,
    )?);
    assertions_b.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &approver,
    )?);
    assertions_b.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_b = make_override("ovr-sep-shared")?;
    assert!(!ovr_b.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_b,
        now,
    ));
    let dec_b = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_b,
        override_grant: Some(ovr_b),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_b,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch
        }
    );

    // Case C1 (non-short-circuiting): bedside-census unverified AND approver issues
    // pump-activity ActiveUse::Safe -> STILL OverrideScopeMismatch (not AdditionalSafetySourceUnverified).
    let mut assertions_c1 = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_c1.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &approver,
    )?);
    assertions_c1.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_c1 = make_override("ovr-sep-shared")?;
    assert!(!ovr_c1.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_c1,
        now,
    ));
    let dec_c1 = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_c1,
        override_grant: Some(ovr_c1),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_c1,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch
        }
    );

    // Case C2 (sticky conflict): both approver AND nurse issue bedside-census PatientInCare::Safe ->
    // STILL OverrideScopeMismatch.
    let mut assertions_c2 = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_c2.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &approver,
    )?);
    assertions_c2.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &nurse,
    )?);
    assertions_c2.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &biomed,
    )?);
    assertions_c2.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_c2 = make_override("ovr-sep-shared")?;
    assert!(!ovr_c2.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_c2,
        now,
    ));
    let dec_c2 = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_c2,
        override_grant: Some(ovr_c2),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_c2,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::OverrideScopeMismatch
        }
    );

    // Case F (requester self-attestation on additional source ignored): requester issues
    // bedside-census PatientInCare::Safe without nurse -> AdditionalSourceUnverified.
    let mut assertions_f = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_f.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &requester_id,
    )?);
    assertions_f.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &biomed,
    )?);
    assertions_f.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_f = make_override("ovr-sep-shared")?;
    let dec_f = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_f,
        override_grant: Some(ovr_f),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_f,
        SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::AdditionalSourceUnverified
        }
    );

    // Case D (allowed non-clinical additional source + ignored unpermitted/wrong-asset/
    // wrong-tenant/unrelated-source approver assertions + one-shot consumption):
    // approver issues ha-telemetry ServiceHealth::Safe while independent nurse & biomed attest
    // clinical Safe -> Allow! Proves none of the earlier Blocked/SafetyUnknown cases consumed
    // ovr-sep-shared.
    let mut assertions_d = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_d.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &nurse,
    )?);
    assertions_d.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &biomed,
    )?);
    assertions_d.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &approver,
    )?);
    // Unpermitted property on ha-telemetry from approver -> ignored.
    assertions_d.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &approver,
    )?);
    // Wrong-asset PatientInCare::Safe from approver -> ignored.
    assertions_d.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Safe,
        issuer: approver.clone(),
        source_id: "bedside-census".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    })?);
    // Wrong-tenant PatientInCare::Safe from approver -> ignored.
    assertions_d.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t_other,
        asset_id: a.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Safe,
        issuer: approver.clone(),
        source_id: "bedside-census".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    })?);
    // Unrequired source_id from approver -> ignored.
    assertions_d.push(make_assertion(
        "unrelated-source",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &approver,
    )?);
    let ovr_d = make_override("ovr-sep-shared")?;
    assert!(ovr_d.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_d,
        now,
    ));
    let dec_d = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_d,
        override_grant: Some(ovr_d),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(dec_d, SafetyDecision::Allow);

    // Repeating with the exact same override_id fails because ovr-sep-shared was consumed on Allow.
    let ovr_replay = make_override("ovr-sep-shared")?;
    assert!(matches!(
        store.evaluate_asset_safety(SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a,
            requester: &req,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &assertions_d,
            override_grant: Some(ovr_replay),
            redundancy_reservation: Some(&resv),
            execution_gates: Some(&gates),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Case E (veto from approver): approver issues bedside-census PatientInCare::Unsafe ->
    // override remains structurally valid (not Safe from approver), blocked by
    // PatientInCareVeto (NOT OverrideScopeMismatch).
    let mut assertions_e = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
    assertions_e.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Unsafe,
        &approver,
    )?);
    assertions_e.push(make_assertion(
        "bedside-census",
        SafetyProperty::PatientInCare,
        SafetyValue::Safe,
        &nurse,
    )?);
    assertions_e.push(make_assertion(
        "pump-activity",
        SafetyProperty::ActiveUse,
        SafetyValue::Safe,
        &biomed,
    )?);
    assertions_e.push(make_assertion(
        "ha-telemetry",
        SafetyProperty::ServiceHealth,
        SafetyValue::Safe,
        &monitor,
    )?);
    let ovr_e = make_override("ovr-sep-veto")?;
    assert!(ovr_e.is_valid_for(
        &profile,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_e,
        now,
    ));
    let dec_e = store.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_e,
        override_grant: Some(ovr_e),
        redundancy_reservation: Some(&resv),
        execution_gates: Some(&gates),
    })?;
    assert_eq!(
        dec_e,
        SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto
        }
    );

    // Case G (expired and stale PatientInCare::Safe from approver on fresh asset with no prior
    // watermark are ignored by reconcile_additional_sources and evaluate to Allow).
    let (_clock_g, mut store_g) = clocked_store(now);
    let board_g = principal("safety-board@hospital.example")?;
    bootstrap_authorities(
        &mut store_g,
        &t,
        BTreeSet::from([board_g.clone()]),
        requester_id.clone(),
        now,
    )?;
    store_g.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_other.clone(),
        display_name: "icu-pump-clean".to_owned(),
        hostname: Some("pump-02.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-pump-sep-02", now, None)?],
        actor: auth_requester_principal(&t, requester_id.clone())?,
        observed_at_unix: now,
    })?;
    let mut profile_g = profile;
    profile_g.asset_id = a_other.clone();
    store_g.upsert_safety_profile(profile_update_request(
        &store_g,
        profile_g.clone(),
        requester_id.clone(),
        now,
        Some(board_g),
    )?)?;
    let gates_g = valid_execution_gates(&t, &a_other, &req, "patch.apply", now)?;
    let resv_g = valid_redundancy_reservation(&t, &a_other, "patch.apply", now)?;
    let mut assertions_g = full_safe_assertions(&t, &a_other, &owner, &monitor, now)?;
    assertions_g.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Safe,
        issuer: nurse,
        source_id: "bedside-census".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    })?);
    assertions_g.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: biomed,
        source_id: "pump-activity".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    })?);
    assertions_g.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::ServiceHealth,
        value: SafetyValue::Safe,
        issuer: monitor,
        source_id: "ha-telemetry".to_owned(),
        observed_at_unix: now - 10,
        expires_at_unix: now + 300,
    })?);
    // Stale (> max_assertion_age_secs) PatientInCare::Safe from approver -> ignored (ordered
    // before the expired reading so watermark timestamps remain monotonically non-decreasing).
    assertions_g.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::PatientInCare,
        value: SafetyValue::Safe,
        issuer: approver.clone(),
        source_id: "bedside-census".to_owned(),
        observed_at_unix: now - 601,
        expires_at_unix: now + 300,
    })?);
    // Expired ActiveUse::Safe from approver on pump-activity -> ignored.
    assertions_g.push(verify_test_assertion(SafetyAssertion {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: approver.clone(),
        source_id: "pump-activity".to_owned(),
        observed_at_unix: now - 100,
        expires_at_unix: now,
    })?);
    let ovr_g = verify_test_override(SafetyOverride {
        tenant_id: t.clone(),
        asset_id: a_other.clone(),
        override_id: "ovr-sep-stale-noise".to_owned(),
        action_id: "patch.apply".to_owned(),
        management_path: ManagementPath::VendorApi,
        requester: requester_id,
        approver,
        issued_at_unix: now - 30,
        expires_at_unix: now + 300,
        reason: "stale noise check".to_owned(),
    })?;
    assert!(ovr_g.is_valid_for(
        &profile_g,
        &req,
        "patch.apply",
        ManagementPath::VendorApi,
        &assertions_g,
        now,
    ));
    let dec_g = store_g.evaluate_asset_safety(SafetyEvaluationRequest {
        tenant_id: &t,
        asset_id: &a_other,
        requester: &req,
        action_id: "patch.apply",
        intrusion: ActionIntrusion::Intrusive,
        target_selection: TargetSelection::NamedAsset,
        management_path: ManagementPath::VendorApi,
        assertions: &assertions_g,
        override_grant: Some(ovr_g),
        redundancy_reservation: Some(&resv_g),
        execution_gates: Some(&gates_g),
    })?;
    assert_eq!(dec_g, SafetyDecision::Allow);
    Ok(())
}
