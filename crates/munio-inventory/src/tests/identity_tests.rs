use super::*;

#[test]
fn error_exit_codes_and_display_sanitization() -> TestResult {
    let cases: Vec<(InventoryError, MunioExitCode, &str)> = vec![
        (
            InventoryError::InvalidAssetId,
            MunioExitCode::ValidationError,
            "asset id must be a canonical non-nil",
        ),
        (
            InventoryError::NilTenant,
            MunioExitCode::ValidationError,
            "nil tenant id",
        ),
        (
            InventoryError::TenantMismatch,
            MunioExitCode::AuthDenied,
            "tenant id mismatch",
        ),
        (
            InventoryError::InvalidField {
                field: "alias.issuer",
                detail: "bad",
            },
            MunioExitCode::ValidationError,
            "alias.issuer",
        ),
        (
            InventoryError::TenantNotFound("t\x1b[31m-id".to_owned()),
            MunioExitCode::NotFound,
            "not found",
        ),
        (
            InventoryError::AssetNotFound("a\x1b[31mb".to_owned()),
            MunioExitCode::NotFound,
            "not found",
        ),
        (
            InventoryError::AssetQuarantined("q-id".to_owned()),
            MunioExitCode::PolicyRefused,
            "quarantined",
        ),
        (
            InventoryError::AssetInactive("r-id".to_owned()),
            MunioExitCode::PolicyRefused,
            "not active",
        ),
        (
            InventoryError::UnauthenticatedIngest,
            MunioExitCode::AuthDenied,
            "authenticated source",
        ),
        (
            InventoryError::LimitExceeded {
                limit: "aliases",
                max: 64,
                found: 65,
            },
            MunioExitCode::ValidationError,
            "65 > 64",
        ),
        (
            InventoryError::DuplicateEntity {
                kind: "asset",
                id: "dup".to_owned(),
            },
            MunioExitCode::Conflict,
            "duplicate asset",
        ),
        (
            InventoryError::AdjudicationConflict("conflict"),
            MunioExitCode::Conflict,
            "adjudication conflict",
        ),
        (
            InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                limit: 10,
                observed: 11,
            },
            MunioExitCode::PolicyRefused,
            "11 > 10",
        ),
        (
            InventoryError::GraphFormat("bad json"),
            MunioExitCode::ValidationError,
            "OpenGraph format error",
        ),
        (
            InventoryError::EvidenceProjection("schema err".to_owned()),
            MunioExitCode::ValidationError,
            "evidence projection failed",
        ),
    ];
    for (err, expected_code, expected_substr) in cases {
        assert_eq!(err.exit_code(), expected_code);
        let rendered = err.to_string();
        assert!(rendered.contains(expected_substr));
        assert!(!rendered.contains('\x1b'));
    }
    Ok(())
}

#[test]
fn asset_id_and_alias_and_enum_parsers() -> TestResult {
    assert_eq!(
        AssetId::parse("00000000-0000-0000-0000-000000000000"),
        Err(InventoryError::InvalidAssetId)
    );
    assert_eq!(
        AssetId::parse("not-a-uuid"),
        Err(InventoryError::InvalidAssetId)
    );
    let id = asset_id(1)?;
    assert_eq!(id.to_string(), id.as_str());

    for (raw, expected) in [
        ("active", Some(AssetLifecycleState::Active)),
        ("quarantined", Some(AssetLifecycleState::Quarantined)),
        ("retired", Some(AssetLifecycleState::Retired)),
        ("cloned", Some(AssetLifecycleState::Cloned)),
        ("reimaged", Some(AssetLifecycleState::Reimaged)),
        ("unknown", None),
    ] {
        assert_eq!(AssetLifecycleState::parse(raw), expected);
        if let Some(state) = expected {
            assert_eq!(state.to_string(), raw);
            assert_eq!(state.is_targetable(), state == AssetLifecycleState::Active);
        }
    }

    assert_eq!(
        AliasAuthority::AuthoritativeEnrolled.as_str(),
        "authoritative-enrolled"
    );
    assert_eq!(AliasAuthority::WeakIdentifier.as_str(), "weak-identifier");
    assert_eq!(AliasUniquenessScope::TenantWide.as_str(), "tenant-wide");
    assert_eq!(AliasUniquenessScope::IssuerRealm.as_str(), "issuer-realm");

    assert_eq!(
        LifecycleReconciliationKind::Reimage.predecessor_next_state(),
        AssetLifecycleState::Reimaged
    );
    assert_eq!(
        LifecycleReconciliationKind::ReEnrolment.predecessor_next_state(),
        AssetLifecycleState::Retired
    );
    assert_eq!(
        LifecycleReconciliationKind::VmClone.predecessor_next_state(),
        AssetLifecycleState::Cloned
    );
    assert_eq!(
        LifecycleReconciliationKind::VdiPoolMember.predecessor_next_state(),
        AssetLifecycleState::Active
    );
    assert_eq!(
        LifecycleReconciliationKind::HostnameReuse.predecessor_next_state(),
        AssetLifecycleState::Active
    );
    assert_eq!(LifecycleReconciliationKind::Reimage.as_str(), "reimage");
    assert_eq!(
        LifecycleReconciliationKind::ReEnrolment.as_str(),
        "re-enrolment"
    );
    assert_eq!(LifecycleReconciliationKind::VmClone.as_str(), "vm-clone");
    assert_eq!(
        LifecycleReconciliationKind::VdiPoolMember.as_str(),
        "vdi-pool-member"
    );
    assert_eq!(
        LifecycleReconciliationKind::HostnameReuse.as_str(),
        "hostname-reuse"
    );

    assert_eq!(
        AmbiguityReason::AliasCollisionAcrossAssets.as_str(),
        "alias-collision-across-assets"
    );
    assert_eq!(
        AmbiguityReason::ConflictingAuthoritativeAliases.as_str(),
        "conflicting-authoritative-aliases"
    );

    for (action, label) in [
        (IdentityHistoryAction::Created, "created"),
        (IdentityHistoryAction::AliasesUpdated, "aliases-updated"),
        (
            IdentityHistoryAction::SafetyProfileUpdated,
            "safety-profile-updated",
        ),
        (IdentityHistoryAction::Quarantined, "quarantined"),
        (IdentityHistoryAction::Merged, "merged"),
        (IdentityHistoryAction::Split, "split"),
        (
            IdentityHistoryAction::QuarantineCleared,
            "quarantine-cleared",
        ),
        (
            IdentityHistoryAction::LifecycleReconciled,
            "lifecycle-reconciled",
        ),
    ] {
        assert_eq!(action.as_str(), label);
    }

    // Alias validation edge cases
    let mut bad = raw_auth_alias("cert-1", 100, Some(200));
    assert!(bad.validate().is_ok());
    assert!(!bad.is_active_at(99));
    assert!(bad.is_active_at(100));
    assert!(bad.is_active_at(199));
    assert!(!bad.is_active_at(200));
    assert_eq!(
        bad.collision_key(),
        AliasCollisionKey::TenantWide {
            namespace: "device-cert".to_owned(),
            value: "cert-1".to_owned(),
        }
    );
    assert!(bad.collision_key().to_string().starts_with("tenant:"));

    bad.confidence_bps = 10_001;
    assert!(matches!(
        bad.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.confidence_bps",
            ..
        })
    ));
    bad.confidence_bps = 10_000;
    bad.valid_until_unix = Some(99);
    assert!(matches!(
        bad.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.valid_until_unix",
            ..
        })
    ));
    bad.valid_until_unix = Some(200);
    assert!(matches!(
        VerifiedExternalIdAlias::weak(&tenant_a()?, bad.clone()),
        Err(InventoryError::InvalidField {
            field: "alias.authority",
            ..
        })
    ));
    bad.issuer = "BAD UPPER".to_owned();
    assert!(matches!(
        bad.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.issuer",
            ..
        })
    ));
    bad.issuer = "munio-ca".to_owned();
    bad.value = "has\nnewline".to_owned();
    assert!(matches!(
        bad.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));
    bad.value = "   ".to_owned();
    assert!(matches!(
        bad.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));

    let weak = weak_alias("hostname", "ws-01")?;
    assert_eq!(
        weak.collision_key(),
        AliasCollisionKey::IssuerRealm {
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            namespace: "hostname".to_owned(),
            value: "ws-01".to_owned(),
        }
    );
    assert!(weak.collision_key().to_string().starts_with("issuer:"));
    Ok(())
}

#[test]
fn authoritative_correlation_weak_non_displacement_and_collision_quarantine() -> TestResult {
    let (clock, mut store) = clocked_store(300);
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;
    let a1 = asset_id(1)?;
    let a2 = asset_id(2)?;
    let a3 = asset_id(3)?;
    let a4 = asset_id(4)?;
    let actor = principal("collector@hospital.example")?;

    // Nil tenant rejected
    assert_eq!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: TenantId::nil(),
            proposed_asset_id: a1.clone(),
            display_name: "bad".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("c1", 100, None)?],
            actor: auth_requester_principal(&tenant_a()?, actor.clone())?,
            observed_at_unix: 200,
        }),
        Err(InventoryError::NilTenant)
    );

    // Empty aliases and inactive aliases rejected
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ws-1".to_owned(),
            hostname: None,
            aliases: vec![],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 200,
        }),
        Err(InventoryError::InvalidField {
            field: "observation.aliases",
            ..
        })
    ));
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ws-1".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("c1", 500, None)?],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 200,
        }),
        Err(InventoryError::InvalidField {
            field: "observation.aliases",
            ..
        })
    ));

    // Register enrolled asset A1
    let out1 = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ws-1".to_owned(),
        hostname: Some("ws-1.hospital.example".to_owned()),
        aliases: vec![
            auth_alias("cert-1", 100, None)?,
            weak_alias("hostname", "ws-1")?,
        ],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 200,
    })?;
    assert_eq!(
        out1,
        CorrelationOutcome::CreatedNew {
            asset_id: a1.clone()
        }
    );

    // Duplicate proposed ID for brand new authoritative alias rejected
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ws-dup".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-unique", 100, None)?],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 205,
        }),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));

    // Same authoritative alias updates existing A1
    let out_match = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a4.clone(),
        display_name: "ws-1-updated".to_owned(),
        hostname: Some("ws-1b.hospital.example".to_owned()),
        aliases: vec![
            auth_alias("cert-1", 100, None)?,
            weak_alias("serial", "SN-1")?,
        ],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 210,
    })?;
    assert_eq!(
        out_match,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone()
        }
    );
    let fetched_a1 = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
    assert_eq!(fetched_a1.display_name, "ws-1-updated");
    assert_eq!(fetched_a1.aliases.len(), 3);
    assert!(fetched_a1.has_active_authoritative_alias(210));
    assert!(fetched_a1.is_targetable());

    // Weak-identifier-only observation with SAME hostname does NOT merge into or displace A1
    let weak_out = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "unverified-ws-1".to_owned(),
        hostname: Some("ws-1.hospital.example".to_owned()),
        aliases: vec![weak_alias("hostname", "ws-1")?],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 220,
    })?;
    assert_eq!(
        weak_out,
        CorrelationOutcome::WeakIdentifierOnlyNew {
            asset_id: a2.clone()
        }
    );
    let a1_after_weak = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
    assert_eq!(a1_after_weak.lifecycle_state, AssetLifecycleState::Active);
    assert_eq!(a1_after_weak.display_name, "ws-1-updated");

    // Duplicate weak-only proposed asset ID rejected
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "dup-weak".to_owned(),
            hostname: None,
            aliases: vec![weak_alias("mac", "aa:bb:cc:dd:ee:ff")?],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 225,
        }),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));

    // Tenant isolation: tenant B cannot see tenant A assets
    assert_eq!(store.get_asset(&t_b, &a1)?, None);
    assert!(store.list_assets(&t_b)?.is_empty());
    assert_eq!(store.list_assets(&t_a)?.len(), 2);

    // Register second authoritative asset A3
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "ws-3".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-3", 100, None)?],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 230,
    })?;

    // Conflicting authoritative aliases pointing to A1 and A3 -> quarantine BOTH!
    let conflict = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a4.clone(),
        display_name: "confused".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-1", 100, None)?,
            auth_alias("cert-3", 100, None)?,
        ],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 240,
    })?;
    match conflict {
        CorrelationOutcome::QuarantinedAmbiguous {
            asset_ids, reason, ..
        } => {
            assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
            assert!(asset_ids.contains(&a1));
            assert!(asset_ids.contains(&a3));
            assert_eq!(asset_ids.len(), 2);
        }
        other => return Err(format!("expected quarantine, got {other:?}").into()),
    }

    // Subsequent observation matching quarantined asset A1 fails closed
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "retry-a1".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-1", 100, None)?],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 245,
        }),
        Err(InventoryError::AssetQuarantined(_))
    ));

    // Clear quarantine on A1 and A3 with verified independent clearance adjudication
    ensure_quarantine_clearance_board(
        &mut store,
        &t_a,
        &principal("quarantine-board@hospital.example")?,
        249,
    )?;
    let cleared = clear_quarantine_adjudicated(
        &mut store,
        &t_a,
        &a1,
        principal("secops@hospital.example")?,
        250,
        "verified hardware identity",
        BTreeSet::from([a3.clone()]),
    )?;
    assert_eq!(cleared.lifecycle_state, AssetLifecycleState::Active);
    assert_eq!(cleared.quarantine_reason, None);
    // Clearing quarantine on already-active asset fails closed
    assert!(matches!(
        clear_quarantine_adjudicated(
            &mut store,
            &t_a,
            &a1,
            principal("secops@hospital.example")?,
            251,
            "duplicate clear",
            BTreeSet::new(),
        ),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    clear_quarantine_adjudicated(
        &mut store,
        &t_a,
        &a3,
        principal("secops@hospital.example")?,
        252,
        "verified hardware identity",
        BTreeSet::new(),
    )?;

    // Overlapping future-dated authoritative alias on a5 is rejected fail-closed at admission
    // while a1 still holds active unbounded cert-1 [100, None).
    let a5 = asset_id(5)?;
    let overlap_err = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a5.clone(),
        display_name: "vdi-dup-cert".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-a5", 100, None)?,
            auth_alias("cert-1", 265, None)?,
        ],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 260,
    });
    assert!(matches!(
        overlap_err,
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Non-overlapping touching intervals [100, 265) and [265, None) on distinct assets succeed.
    clock.set(260);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a5,
        display_name: "vdi-clean-cert".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-reissued", 100, Some(265))?],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 260,
    })?;
    clock.set(300);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: a4,
        display_name: "vdi-reissued-successor".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-reissued", 265, None)?],
        actor: auth_requester_principal(&t_a, actor)?,
        observed_at_unix: 270,
    })?;

    // Duplicate alias keys inside one request rejected; > MAX_ALIASES_PER_ASSET rejected
    let dup_key = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: asset_id(6)?,
        display_name: "dup-keys".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("same", 100, None)?,
            auth_alias("same", 100, None)?,
        ],
        actor: auth_requester_principal(&t_a, principal("collector@hospital.example")?)?,
        observed_at_unix: 280,
    });
    assert!(matches!(
        dup_key,
        Err(InventoryError::DuplicateEntity { kind: "alias", .. })
    ));

    let too_many: Vec<VerifiedExternalIdAlias> = (0..=MAX_ALIASES_PER_ASSET)
        .map(|i| weak_alias("tag", &format!("v-{i}")))
        .collect::<Result<Vec<_>, _>>()?;
    let over_limit = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: asset_id(7)?,
        display_name: "too-many".to_owned(),
        hostname: None,
        aliases: too_many,
        actor: auth_requester_principal(&t_a, principal("collector@hospital.example")?)?,
        observed_at_unix: 280,
    });
    assert!(matches!(
        over_limit,
        Err(InventoryError::LimitExceeded {
            limit: "asset.aliases",
            ..
        })
    ));

    let events = store.drain_outbox(&t_a)?;
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetObserved)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetQuarantined)
    );
    assert!(store.drain_outbox(&t_a)?.is_empty());
    Ok(())
}

#[test]
fn lifecycle_reconciliation_and_explicit_merge_split_adjudication() -> TestResult {
    let (_clock, mut store) = clocked_store(300);
    let t = tenant_a()?;
    let a1 = asset_id(10)?;
    let a2 = asset_id(11)?;
    let a3 = asset_id(12)?;
    let a4 = asset_id(13)?;
    let actor = principal("admin@hospital.example")?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "server-01".to_owned(),
        hostname: Some("srv01.hospital.example".to_owned()),
        aliases: vec![
            auth_alias("cert-old", 100, None)?,
            weak_alias("serial", "SER-01")?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 100,
    })?;

    // Reimage creates distinct successor with NeverInherit and transitions predecessor to Reimaged
    let succ = store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
        tenant_id: t.clone(),
        predecessor_asset_id: a1.clone(),
        successor_asset_id: a2.clone(),
        kind: LifecycleReconciliationKind::Reimage,
        successor_display_name: "server-01-reimaged".to_owned(),
        successor_hostname: Some("srv01.hospital.example".to_owned()),
        successor_aliases: vec![
            auth_alias("cert-new", 200, None)?,
            weak_alias("serial", "SER-01")?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: 200,
        reason: "os upgrade reimage".to_owned(),
    })?;
    assert_eq!(succ.predecessor_asset_id, Some(a1.clone()));
    assert_eq!(
        succ.authority_inheritance,
        AuthorityInheritancePolicy::NeverInherit
    );
    let pred = store.get_asset(&t, &a1)?.ok_or("missing predecessor")?;
    assert_eq!(pred.lifecycle_state, AssetLifecycleState::Reimaged);
    assert!(!pred.is_targetable());

    // Same predecessor/successor fails closed
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a2.clone(),
            successor_asset_id: a2.clone(),
            kind: LifecycleReconciliationKind::VmClone,
            successor_display_name: "bad".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("cert-x", 210, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: 210,
            reason: "invalid".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Register a3 and merge a3 into a2
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "server-01-dup".to_owned(),
        hostname: None,
        aliases: vec![weak_alias("mac", "00:11:22:33:44:55")?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 220,
    })?;
    let mut retired = BTreeSet::new();
    retired.insert(a3.clone());
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a2.clone(),
        retired_asset_ids: retired,
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: 230,
        reason: "confirmed same hardware via CMDB".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert_eq!(merged.aliases.len(), 3);
    let a3_after = store.get_asset(&t, &a3)?.ok_or("missing a3")?;
    assert_eq!(a3_after.lifecycle_state, AssetLifecycleState::Retired);

    // Merge conflict cases
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: BTreeSet::new(),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: 231,
            reason: "empty".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let mut self_set = BTreeSet::new();
    self_set.insert(a2.clone());
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: self_set,
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: 231,
            reason: "self".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Split moved alias out of a2 into a4
    let mut moved_keys = BTreeSet::new();
    moved_keys.insert(weak_alias("mac", "00:11:22:33:44:55")?.collision_key());
    let split_asset = store.adjudicate_split(SplitAdjudicationRequest {
        tenant_id: t.clone(),
        source_asset_id: a2.clone(),
        new_asset_id: a4.clone(),
        new_display_name: "nic-dongle-host".to_owned(),
        new_hostname: Some("dongle.hospital.example".to_owned()),
        moved_alias_keys: moved_keys,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: 240,
        reason: "USB Ethernet adapter moved to another workstation".to_owned(),
    })?;
    assert_eq!(split_asset.aliases.len(), 1);
    assert_eq!(split_asset.predecessor_asset_id, Some(a2.clone()));
    assert_eq!(
        split_asset.authority_inheritance,
        AuthorityInheritancePolicy::NeverInherit
    );
    let a2_after_split = store.get_asset(&t, &a2)?.ok_or("missing a2")?;
    assert_eq!(a2_after_split.aliases.len(), 2);

    // Split rejecting all remaining aliases or missing alias keys
    let mut all_keys: BTreeSet<AliasCollisionKey> = a2_after_split
        .aliases
        .iter()
        .map(VerifiedExternalIdAlias::collision_key)
        .collect();
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a2.clone(),
            new_asset_id: asset_id(14)?,
            new_display_name: "empty-source".to_owned(),
            new_hostname: None,
            moved_alias_keys: all_keys.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: 245,
            reason: "bad".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    all_keys.insert(AliasCollisionKey::TenantWide {
        namespace: "missing".to_owned(),
        value: "key".to_owned(),
    });
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a2.clone(),
            new_asset_id: asset_id(14)?,
            new_display_name: "missing-key".to_owned(),
            new_hostname: None,
            moved_alias_keys: all_keys,
            actor: auth_requester_principal(&t, actor)?,
            occurred_at_unix: 245,
            reason: "bad".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let hist = store.identity_history(&t, &a2)?;
    assert_eq!(hist.len(), 3);
    assert_eq!(hist[0].action, IdentityHistoryAction::LifecycleReconciled);
    assert_eq!(hist[1].action, IdentityHistoryAction::Merged);
    assert_eq!(hist[2].action, IdentityHistoryAction::Split);

    let events = store.drain_outbox(&t)?;
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetIdentityMerged)
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetIdentitySplit)
    );
    for kind in [
        InventoryDomainEventKind::AssetObserved,
        InventoryDomainEventKind::AssetIdentityMerged,
        InventoryDomainEventKind::AssetIdentitySplit,
        InventoryDomainEventKind::AssetQuarantined,
        InventoryDomainEventKind::AssetQuarantineCleared,
        InventoryDomainEventKind::SafetyProfileChanged,
        InventoryDomainEventKind::InventoryChanged,
        InventoryDomainEventKind::QueryResultAvailable,
    ] {
        assert!(!kind.to_string().is_empty());
    }
    Ok(())
}

#[test]
fn alias_collision_keys_are_injective_and_authority_never_downgrades() -> TestResult {
    let now = 1_797_070_000u64;
    let (_clock, mut store) = clocked_store(now + 100);
    let t = tenant_a()?;
    let a1 = asset_id(0xA1)?;
    let a2 = asset_id(0xA2)?;
    let actor = principal("operator@hospital.example")?;

    // Colons in values cannot collide across (issuer, realm, namespace, value) tuples
    let k_a = ExternalIdAlias {
        namespace: "ns".to_owned(),
        value: "b:c".to_owned(),
        issuer: "a".to_owned(),
        realm: "r1".to_owned(),
        uniqueness_scope: AliasUniquenessScope::IssuerRealm,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
        valid_from_unix: 100,
        valid_until_unix: None,
    }
    .collision_key();
    let k_b = ExternalIdAlias {
        namespace: "ns".to_owned(),
        value: "c".to_owned(),
        issuer: "a:b".to_owned(),
        realm: "r1".to_owned(),
        uniqueness_scope: AliasUniquenessScope::IssuerRealm,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
        valid_from_unix: 100,
        valid_until_unix: None,
    }
    .collision_key();
    assert_ne!(k_a, k_b);

    // Weak/unverified alias sharing the same key never downgrades a verified authoritative alias
    let verified_alias = auth_alias("cert-solid", 100, None)?;
    let match_alias = auth_alias("cert-match", 100, None)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Solid Host".to_owned(),
        hostname: None,
        aliases: vec![verified_alias, match_alias.clone()],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let weak_same_key = VerifiedExternalIdAlias::weak(
        &t,
        ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-solid".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 5_000,
            valid_from_unix: 100,
            valid_until_unix: None,
        },
    )?;
    let weak_extra = weak_alias("tag", "extra")?;
    // Match a1 via cert-match while sending a weak/unverified shadow of cert-solid: rejected fail-closed!
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xA9)?,
            display_name: "Solid Host".to_owned(),
            hostname: None,
            aliases: vec![match_alias, weak_same_key.clone(), weak_extra],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now + 10,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let stored_a1 = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
    let cert_entry = stored_a1
        .aliases
        .iter()
        .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
        .ok_or("missing device-cert alias")?;
    assert_eq!(
        cert_entry.alias().authority,
        AliasAuthority::AuthoritativeEnrolled
    );
    assert!(cert_entry.is_verified_authoritative());

    // Merge with carry_aliases upgrades weak alias on survivor when retired holds verified authoritative
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "Weak Host".to_owned(),
        hostname: None,
        aliases: vec![weak_same_key],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 20,
    })?;
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a2.clone(),
        retired_asset_ids: BTreeSet::from([a1]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 30,
        reason: "Promote verified alias onto survivor".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let promoted = merged
        .aliases
        .iter()
        .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
        .ok_or("missing promoted alias")?;
    assert_eq!(
        promoted.alias().authority,
        AliasAuthority::AuthoritativeEnrolled
    );
    assert!(promoted.is_verified_authoritative());

    // Reverse merge: survivor already holds verified authoritative cert-solid, retired holds weak cert-solid -> survivor keeps authoritative
    let a3 = asset_id(0xA3)?;
    let weak_crypto_verified = VerifiedExternalIdAlias::weak(
        &t,
        ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-solid".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 7_000,
            valid_from_unix: 100,
            valid_until_unix: None,
        },
    )?;
    // WeakIdentifier never correlates as AuthoritativeEnrolled
    let weak_outcome = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "Weak Verified Host".to_owned(),
        hostname: None,
        aliases: vec![weak_crypto_verified],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 35,
    })?;
    assert_eq!(
        weak_outcome,
        CorrelationOutcome::WeakIdentifierOnlyNew {
            asset_id: a3.clone()
        }
    );
    let merged_rev = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a2,
        retired_asset_ids: BTreeSet::from([a3]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 40,
        reason: "Authoritative survivor must not downgrade to retired weak alias".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let kept_auth = merged_rev
        .aliases
        .iter()
        .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
        .ok_or("missing kept auth alias")?;
    assert_eq!(
        kept_auth.alias().authority,
        AliasAuthority::AuthoritativeEnrolled
    );
    assert!(kept_auth.is_verified_authoritative());

    // An authoritative observation MUST NOT match an existing asset whose same key is WeakIdentifier
    let a4 = asset_id(0xA4)?;
    let a5 = asset_id(0xA5)?;
    let weak_verified_only = VerifiedExternalIdAlias::weak(
        &t,
        ExternalIdAlias {
            namespace: "device-cert".to_owned(),
            value: "cert-weak-verified".to_owned(),
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 7_500,
            valid_from_unix: 100,
            valid_until_unix: None,
        },
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a4.clone(),
        display_name: "Weak Verified Asset".to_owned(),
        hostname: None,
        aliases: vec![weak_verified_only],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 45,
    })?;
    let auth_no_match = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a5.clone(),
        display_name: "True Authoritative Asset".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-weak-verified", 100, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 46,
    })?;
    assert_eq!(
        auth_no_match,
        CorrelationOutcome::CreatedNew {
            asset_id: a5.clone()
        }
    );

    // Weak-onto-weak merge preserves survivor's weak alias metadata rather than overwriting with retired's weak alias
    let a6 = asset_id(0xA6)?;
    let survivor_weak = VerifiedExternalIdAlias::weak(
        &t,
        ExternalIdAlias {
            namespace: "tag".to_owned(),
            value: "shared-weak".to_owned(),
            issuer: "survivor-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 9_000,
            valid_from_unix: 100,
            valid_until_unix: None,
        },
    )?;
    let retired_weak = VerifiedExternalIdAlias::weak(
        &t,
        ExternalIdAlias {
            namespace: "tag".to_owned(),
            value: "shared-weak".to_owned(),
            issuer: "retired-sensor".to_owned(),
            realm: "campus-west".to_owned(),
            uniqueness_scope: AliasUniquenessScope::TenantWide,
            authority: AliasAuthority::WeakIdentifier,
            confidence_bps: 1_000,
            valid_from_unix: 100,
            valid_until_unix: None,
        },
    )?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a6.clone(),
        display_name: "Weak Survivor".to_owned(),
        hostname: None,
        aliases: vec![survivor_weak],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 47,
    })?;
    let a7 = asset_id(0xA7)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a7.clone(),
        display_name: "Weak Retired".to_owned(),
        hostname: None,
        aliases: vec![retired_weak],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 48,
    })?;
    let weak_merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a6,
        retired_asset_ids: BTreeSet::from([a7]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: now + 49,
        reason: "Survivor weak alias must not be overwritten by retired weak alias".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let preserved_weak = weak_merged
        .aliases
        .iter()
        .find(|a| a.alias().namespace == "tag" && a.alias().value == "shared-weak")
        .ok_or("missing preserved weak alias")?;
    assert_eq!(preserved_weak.alias().issuer, "survivor-sensor");
    assert_eq!(preserved_weak.alias().confidence_bps, 9_000);
    assert_ne!(a4, a5);
    Ok(())
}

#[test]
fn quarantine_three_way_partial_merge_and_inactive_mutation_guards() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xC1)?;
    let a2 = asset_id(0xC2)?;
    let a3 = asset_id(0xC3)?;
    let actor = principal("operator@hospital.example")?;
    let now = 1_797_071_000u64;
    let (_clock, mut store) = clocked_store(now + 1_000);

    for (id, cert) in [(&a1, "c-1"), (&a2, "c-2"), (&a3, "c-3")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: format!("Host {cert}"),
            hostname: None,
            aliases: vec![auth_alias(cert, now - 100, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now - 100,
        })?;
    }

    // Trigger a 3-way quarantine involving a1, a2, and a3
    let outcome = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xC9)?,
        display_name: "Three-Way Collision".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("c-1", now, None)?,
            auth_alias("c-2", now, None)?,
            auth_alias("c-3", now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    assert!(matches!(
        outcome,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));

    // Upsert safety profile on quarantined asset fails closed
    assert!(matches!(
        store.upsert_safety_profile(profile_update_request(
            &store,
            sample_profile(
                t.clone(),
                a1.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            ),
            actor.clone(),
            now + 5,
            Some(principal("safety-approver@hospital.example")?),
        )?),
        Err(InventoryError::AssetQuarantined(_))
    ));

    let board = principal("quarantine-board@hospital.example")?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    // Partial merge retiring ONLY a2 into a1 leaves a3 unresolved -> survivor a1 MUST stay Quarantined
    let partial_adj = verify_merge_adjudication(
        &t,
        &a1,
        BTreeSet::from([a2.clone()]),
        BTreeSet::from([a1.clone(), a2.clone()]),
        BTreeSet::from([a1.clone(), a2.clone(), a3.clone()]),
        actor.clone(),
        board.clone(),
        "approved partial quarantine merge of a2 into a1",
        store.trusted_now_unix(),
    )?;
    let partial = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2.clone()]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 10,
        reason: "Merge a2 into a1 while a3 still unresolved".to_owned(),
        merge_adjudication: Some(partial_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(partial.lifecycle_state, AssetLifecycleState::Quarantined);

    // Merging with a Retired survivor (a2) fails closed
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: BTreeSet::from([a1.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 14,
            reason: "Retry retired survivor".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Merging a Retired asset (a2) again fails closed
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 15,
            reason: "Retry retired asset".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Splitting a Retired asset (a2) fails closed
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a2.clone(),
            new_asset_id: asset_id(0xCA)?,
            new_display_name: "From Retired".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([AliasCollisionKey::TenantWide {
                namespace: "device-cert".to_owned(),
                value: "c-2".to_owned(),
            }]),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 16,
            reason: "Invalid split of retired".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Upsert safety profile on Retired asset (a2) fails closed
    assert!(matches!(
        store.upsert_safety_profile(profile_update_request(
            &store,
            sample_profile(
                t.clone(),
                a2.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            ),
            actor.clone(),
            now + 17,
            Some(principal("safety-approver@hospital.example")?),
        )?),
        Err(InventoryError::AssetInactive(_))
    ));

    // Reconciling a Retired predecessor (a2) fails closed
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a2,
            successor_asset_id: asset_id(0xCB)?,
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "From Retired".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("c-new", now + 17, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now + 17,
            reason: "Invalid reconcile of retired".to_owned(),
        }),
        Err(InventoryError::AssetInactive(_))
    ));

    // Now merge the remaining peer a3 into a1 -> all peers resolved -> a1 returns to Active
    let resolved_adj = verify_merge_adjudication(
        &t,
        &a1,
        BTreeSet::from([a3.clone()]),
        BTreeSet::from([a1.clone(), a3.clone()]),
        BTreeSet::from([a1.clone(), a3.clone()]),
        actor.clone(),
        board.clone(),
        "approved final quarantine merge of a3 into a1",
        store.trusted_now_unix(),
    )?;
    let resolved = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a3]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 20,
        reason: "Merge final peer a3 into a1".to_owned(),
        merge_adjudication: Some(resolved_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(resolved.lifecycle_state, AssetLifecycleState::Active);

    // 4-way quarantine + external colliding alias / expired-alias merge invariants
    let q1 = asset_id(0xD1)?;
    let q2 = asset_id(0xD2)?;
    let q3 = asset_id(0xD3)?;
    let q4 = asset_id(0xD4)?;
    let q_ext = asset_id(0xD5)?;
    let q_now = now + 500;
    for (id, cert) in [(&q1, "q-c1"), (&q2, "q-c2"), (&q3, "q-c3"), (&q4, "q-c4")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: format!("Q-{cert}"),
            hostname: None,
            aliases: vec![auth_alias(cert, q_now - 100, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: q_now - 50,
        })?;
    }
    // Quarantine q1, q2, q3, q4 together
    let q_out = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD9)?,
        display_name: "Q-Four".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("q-c1", q_now, None)?,
            auth_alias("q-c2", q_now, None)?,
            auth_alias("q-c3", q_now, None)?,
            auth_alias("q-c4", q_now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: q_now,
    })?;
    assert!(matches!(
        q_out,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));
    // Merge q2 into q1 -> q3 and q4 remain -> q1 stays Quarantined AND keeps peers {q3, q4}
    let first_merge_adj = verify_merge_adjudication(
        &t,
        &q1,
        BTreeSet::from([q2.clone()]),
        BTreeSet::from([q1.clone(), q2.clone()]),
        BTreeSet::from([q1.clone(), q2.clone(), q3.clone(), q4.clone()]),
        actor.clone(),
        board.clone(),
        "approved first of four quarantine merge",
        store.trusted_now_unix(),
    )?;
    let first_merge = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: q1.clone(),
        retired_asset_ids: BTreeSet::from([q2]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: q_now + 1,
        reason: "Merge first of four".to_owned(),
        merge_adjudication: Some(first_merge_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(
        first_merge.lifecycle_state,
        AssetLifecycleState::Quarantined
    );
    // Merge q3 into q1 -> q4 STILL remains -> q1 MUST still stay Quarantined (proves peers were not cleared!)
    let second_merge_adj = verify_merge_adjudication(
        &t,
        &q1,
        BTreeSet::from([q3.clone()]),
        BTreeSet::from([q1.clone(), q3.clone()]),
        BTreeSet::from([q1.clone(), q3.clone(), q4.clone()]),
        actor.clone(),
        board.clone(),
        "approved second of four quarantine merge",
        store.trusted_now_unix(),
    )?;
    let second_merge = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: q1.clone(),
        retired_asset_ids: BTreeSet::from([q3]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: q_now + 2,
        reason: "Merge second of four".to_owned(),
        merge_adjudication: Some(second_merge_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(
        second_merge.lifecycle_state,
        AssetLifecycleState::Quarantined
    );

    // Add external active asset q_ext carrying a disjoint expired alias AND a weak alias
    let q_ext_weak = weak_alias("tag", "ext-tag")?;
    let q_ext_expired = auth_alias("q-c1", q_now - 200, Some(q_now - 100))?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: q_ext,
        display_name: "External Active".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("q-ext-only", q_now - 100, None)?,
            q_ext_expired,
            q_ext_weak,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: q_now + 3,
    })?;
    // Merging final peer q4 into q1 at q_now + 10: q_ext only shares EXPIRED q-c1 and weak/non-overlapping aliases -> q1 clears to Active!
    let third_merge_adj = verify_merge_adjudication(
        &t,
        &q1,
        BTreeSet::from([q4.clone()]),
        BTreeSet::from([q1.clone(), q4.clone()]),
        BTreeSet::from([q1.clone(), q4.clone()]),
        actor.clone(),
        board.clone(),
        "approved final peer merge of q4 into q1",
        store.trusted_now_unix(),
    )?;
    let third_merge = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: q1,
        retired_asset_ids: BTreeSet::from([q4]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: q_now + 10,
        reason: "Resolve final peer when external alias is expired".to_owned(),
        merge_adjudication: Some(third_merge_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(third_merge.lifecycle_state, AssetLifecycleState::Active);

    // Non-peer overlapping future authoritative alias window is rejected fail-closed at admission
    let r1 = asset_id(0xE1)?;
    let r2 = asset_id(0xE2)?;
    let r3 = asset_id(0xE3)?;
    let r_now = q_now + 100;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: r1.clone(),
        display_name: "R1".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("r-c1", r_now - 50, None)?,
            auth_alias("r-exp", r_now - 50, Some(r_now))?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now - 20,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: r2.clone(),
        display_name: "R2".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("r-c2", r_now - 50, None)?,
            auth_alias("r-shared", r_now + 2, Some(r_now + 20))?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now - 20,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xE9)?,
        display_name: "R-Collide".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("r-c1", r_now, None)?,
            auth_alias("r-c2", r_now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now,
    })?;
    // Registering r3 with r-shared [r_now-50, None) overlapping r2's [r_now+2, r_now+20) fails closed
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r3.clone(),
            display_name: "R3-NonPeer".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c3", r_now - 50, None)?,
                auth_alias("r-exp", r_now, None)?,
                auth_alias("r-shared", r_now - 50, None)?,
            ],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: r_now + 1,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(store.get_asset(&t, &r3)?.is_none());

    // Fresh pair s1/s2 where s1 carries a disjoint EXPIRED alias s-exp also active on s3 -> s1 clears to Active
    let s1 = asset_id(0xF1)?;
    let s2 = asset_id(0xF2)?;
    let s3 = asset_id(0xF3)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: s1.clone(),
        display_name: "S1".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("s-c1", r_now - 50, None)?,
            auth_alias("s-exp", r_now - 50, Some(r_now))?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now + 5,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: s3,
        display_name: "S3-Disjoint".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("s-c3", r_now - 50, None)?,
            auth_alias("s-exp", r_now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now + 5,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: s2.clone(),
        display_name: "S2".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("s-c2", r_now - 50, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now + 5,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xF9)?,
        display_name: "S-Collide".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("s-c1", r_now + 6, None)?,
            auth_alias("s-c2", r_now + 6, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: r_now + 6,
    })?;
    let s_merged_adj = verify_merge_adjudication(
        &t,
        &s1,
        BTreeSet::from([s2.clone()]),
        BTreeSet::from([s1.clone(), s2.clone()]),
        BTreeSet::from([s1.clone(), s2.clone()]),
        actor.clone(),
        board,
        "approved quarantine merge of s2 into s1",
        store.trusted_now_unix(),
    )?;
    let s_merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: s1,
        retired_asset_ids: BTreeSet::from([s2]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: r_now + 10,
        reason: "Survivor expired alias does not block unquarantine".to_owned(),
        merge_adjudication: Some(s_merged_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(s_merged.lifecycle_state, AssetLifecycleState::Active);

    // Clearing quarantine emits AssetQuarantineCleared outbox event
    let a4 = asset_id(0xC4)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a4.clone(),
        display_name: "Host 4".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("c-4", now + 25, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 25,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xCC)?,
        display_name: "Clash 1-4".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("c-1", now + 26, None)?,
            auth_alias("c-4", now + 26, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 26,
    })?;
    ensure_quarantine_clearance_board(
        &mut store,
        &t,
        &principal("quarantine-board@hospital.example")?,
        now + 27,
    )?;
    let _ = store.drain_outbox(&t)?;
    clear_quarantine_adjudicated(
        &mut store,
        &t,
        &a4,
        actor,
        now + 30,
        "Verified distinct hardware",
        BTreeSet::from([a1]),
    )?;
    let cleared_events = store.drain_outbox(&t)?;
    assert_eq!(cleared_events.len(), 1);
    assert_eq!(
        cleared_events[0].kind,
        InventoryDomainEventKind::AssetQuarantineCleared
    );
    Ok(())
}

#[test]
fn lifecycle_merge_split_and_clear_quarantine_collision_integrity_and_atomicity() -> TestResult {
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let now = 1_797_074_000u64;
    let (_clock, mut store) = clocked_store(now + 100);

    // 1. reconcile_lifecycle_event rejects successor authoritative alias colliding with another
    //    live asset across all 5 lifecycle kinds, leaving predecessor untouched (atomic).
    let live_other = asset_id(0x11)?;
    let pred = asset_id(0x12)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: live_other.clone(),
        display_name: "Other Live".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-live-other", now - 100, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now - 50,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: pred.clone(),
        display_name: "Predecessor".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-pred", now - 100, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now - 50,
    })?;

    for (idx, kind) in [
        LifecycleReconciliationKind::Reimage,
        LifecycleReconciliationKind::ReEnrolment,
        LifecycleReconciliationKind::VmClone,
        LifecycleReconciliationKind::VdiPoolMember,
        LifecycleReconciliationKind::HostnameReuse,
    ]
    .into_iter()
    .enumerate()
    {
        let succ_id = asset_id(0x20 + u8::try_from(idx)?)?;
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: pred.clone(),
                successor_asset_id: succ_id.clone(),
                kind,
                successor_display_name: "Colliding Successor".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("cert-live-other", now - 10, None)?],
                actor: auth_requester_principal(&t, actor.clone())?,
                occurred_at_unix: now,
                reason: "Collision probe".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Atomic: predecessor stays Active and successor was not created
        let pred_after = store.get_asset(&t, &pred)?.ok_or("missing pred")?;
        assert_eq!(pred_after.lifecycle_state, AssetLifecycleState::Active);
        assert!(store.get_asset(&t, &succ_id)?.is_none());
    }

    // For VdiPoolMember & HostnameReuse where predecessor stays Active, colliding with
    // predecessor's own active authoritative alias is also rejected fail-closed.
    for kind in [
        LifecycleReconciliationKind::VdiPoolMember,
        LifecycleReconciliationKind::HostnameReuse,
    ] {
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: pred.clone(),
                successor_asset_id: asset_id(0x29)?,
                kind,
                successor_display_name: "Pred Alias Clone".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("cert-pred", now - 10, None)?],
                actor: auth_requester_principal(&t, actor.clone())?,
                occurred_at_unix: now,
                reason: "Self alias reuse on non-retiring kind".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
    }

    // 2. Overlapping future authoritative alias window is rejected fail-closed at admission,
    //    leaving existing live assets untouched.
    let surv_active = asset_id(0x31)?;
    let ret_src = asset_id(0x32)?;
    let third_peer = asset_id(0x33)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: surv_active.clone(),
        display_name: "Active Survivor".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-surv-act", now - 50, None)?,
            auth_alias("cert-surv-split-extra", now - 50, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now - 20,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: ret_src.clone(),
        display_name: "Retired Carrier".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-ret-src", now - 50, None)?,
            auth_alias("cert-delayed-clash", now + 20, Some(now + 200))?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now - 20,
    })?;
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: third_peer.clone(),
            display_name: "Third Active Peer".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-third", now - 50, None)?,
                auth_alias("cert-delayed-clash", now - 10, None)?,
            ],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(store.get_asset(&t, &third_peer)?.is_none());

    // Quarantine surv_active and ret_src via an ambiguous multi-asset correlation
    let q_trigger = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x35)?,
        display_name: "Ambiguous Correlation".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-surv-act", now + 30, None)?,
            auth_alias("cert-ret-src", now + 30, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now + 30,
    })?;
    assert!(matches!(
        q_trigger,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));

    // 3. adjudicate_split of a Quarantined source MUST keep the new split asset Quarantined
    //    (preventing quarantine laundering), and clear_quarantine succeeds once investigated.
    let split_child = asset_id(0x34)?;
    let split_new = store.adjudicate_split(SplitAdjudicationRequest {
        tenant_id: t.clone(),
        source_asset_id: surv_active.clone(),
        new_asset_id: split_child.clone(),
        new_display_name: "Split From Quarantined".to_owned(),
        new_hostname: None,
        moved_alias_keys: BTreeSet::from([AliasCollisionKey::TenantWide {
            namespace: "device-cert".to_owned(),
            value: "cert-surv-split-extra".to_owned(),
        }]),
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 40,
        reason: "Split off secondary alias from quarantined asset".to_owned(),
    })?;
    let split_src = store.get_asset(&t, &surv_active)?.ok_or("missing surv")?;
    assert_eq!(split_src.lifecycle_state, AssetLifecycleState::Quarantined);
    assert_eq!(split_new.lifecycle_state, AssetLifecycleState::Quarantined);
    ensure_quarantine_clearance_board(
        &mut store,
        &t,
        &principal("quarantine-board@hospital.example")?,
        now + 44,
    )?;
    clear_quarantine_adjudicated(
        &mut store,
        &t,
        &surv_active,
        actor.clone(),
        now + 45,
        "Verified distinct asset after split",
        BTreeSet::from([ret_src.clone()]),
    )?;
    assert_eq!(
        store
            .get_asset(&t, &surv_active)?
            .ok_or("missing surv")?
            .lifecycle_state,
        AssetLifecycleState::Active
    );
    clear_quarantine_adjudicated(
        &mut store,
        &t,
        &split_child,
        actor,
        now + 46,
        "Verified split child hardware",
        BTreeSet::from([ret_src]),
    )?;
    assert_eq!(
        store
            .get_asset(&t, &split_child)?
            .ok_or("missing split child")?
            .lifecycle_state,
        AssetLifecycleState::Active
    );
    Ok(())
}

#[test]
fn delayed_observations_preserve_newer_alias_metadata_and_ignore_stale_additions() -> TestResult {
    let (clock, mut store) = clocked_store(1_500);
    let t = tenant_a()?;
    let a1 = asset_id(0xD1)?;
    let actor = principal("collector@hospital.example")?;
    let verifier = test_verifier_context();

    let make_auth = |valid_until: Option<u64>,
                     confidence_bps: u16|
     -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
        let mut raw = raw_auth_alias("cert-monotonic", 900, valid_until);
        raw.confidence_bps = confidence_bps;
        Ok(VerifiedExternalIdAlias::verify_authoritative(
            &t,
            raw,
            "enroll-alias-proof-alpha",
            &verifier,
        )?)
    };
    let make_weak = |value: &str,
                     confidence_bps: u16|
     -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
        let mut raw = raw_weak_alias("tag", value);
        raw.confidence_bps = confidence_bps;
        Ok(VerifiedExternalIdAlias::weak(&t, raw)?)
    };

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Monotonic Host".to_owned(),
        hostname: Some("mono.hospital.example".to_owned()),
        aliases: vec![make_auth(Some(2_000), 10_000)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 1_000,
    })?;

    // Newer observation renews validity window to 5_000 and attaches tag/fresh
    let renewed = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD2)?,
        display_name: "Monotonic Host".to_owned(),
        hostname: Some("mono.hospital.example".to_owned()),
        aliases: vec![make_auth(Some(5_000), 9_800)?, make_weak("fresh", 9_000)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 1_200,
    })?;
    assert_eq!(
        renewed,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone()
        }
    );
    let hist_after_renew = store.identity_history(&t, &a1)?;
    assert_eq!(hist_after_renew.len(), 2);
    assert_eq!(
        hist_after_renew[1].action,
        IdentityHistoryAction::AliasesUpdated
    );
    assert_eq!(hist_after_renew[1].occurred_at_unix, 1_200);

    // Delayed observation (t=1_100 < 1_200) with shorter validity, lower confidence, and stale tag
    let delayed = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD3)?,
        display_name: "Stale Name".to_owned(),
        hostname: Some("stale.hospital.example".to_owned()),
        aliases: vec![
            make_auth(Some(1_800), 5_000)?,
            make_weak("fresh", 2_000)?,
            make_weak("stale-delayed", 8_000)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 1_100,
    })?;
    assert_eq!(
        delayed,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone()
        }
    );

    let stored = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
    assert_eq!(stored.display_name, "Monotonic Host");
    assert_eq!(stored.updated_at_unix, 1_200);
    assert_eq!(stored.last_seen_unix, Some(1_200));
    assert_eq!(stored.aliases.len(), 2);
    let stored_cert = stored
        .aliases
        .iter()
        .find(|a| a.alias().value == "cert-monotonic")
        .ok_or("missing cert-monotonic")?;
    assert_eq!(stored_cert.alias().valid_until_unix, Some(5_000));
    assert_eq!(stored_cert.alias().confidence_bps, 9_800);
    let stored_fresh = stored
        .aliases
        .iter()
        .find(|a| a.alias().value == "fresh")
        .ok_or("missing fresh")?;
    assert_eq!(stored_fresh.alias().confidence_bps, 9_000);
    assert_eq!(store.identity_history(&t, &a1)?.len(), 2);

    // Observation at t=2_000 (past delayed expiry 1_800, before renewed 5_000) still matches a1
    clock.set(2_000);
    let later = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD4)?,
        display_name: "Monotonic Host".to_owned(),
        hostname: Some("mono.hospital.example".to_owned()),
        aliases: vec![make_auth(Some(5_000), 9_800)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: 2_000,
    })?;
    assert_eq!(
        later,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone()
        }
    );

    // Observation at exact equal timestamp (t=2_000) updates existing cert alias metadata
    let same_ts = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD5)?,
        display_name: "Monotonic Host".to_owned(),
        hostname: Some("mono.hospital.example".to_owned()),
        aliases: vec![
            make_auth(Some(6_000), 9_900)?,
            make_weak("at-equal-ts", 7_000)?,
        ],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: 2_000,
    })?;
    assert_eq!(
        same_ts,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone()
        }
    );
    let updated = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
    assert_eq!(updated.aliases.len(), 3);
    let updated_cert = updated
        .aliases
        .iter()
        .find(|a| a.alias().value == "cert-monotonic")
        .ok_or("missing updated cert")?;
    assert_eq!(updated_cert.alias().valid_until_unix, Some(6_000));
    assert_eq!(store.identity_history(&t, &a1)?.len(), 3);
    Ok(())
}

#[test]
fn matched_alias_mutation_audit_trail_and_history_capacity_fail_closed() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xD6)?;
    let actor = principal("collector@hospital.example")?;
    let base = 1_700_000_000u64;
    let (_clock, mut store) = clocked_store(base + 2_000);

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Audit Host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-audit", base, Some(base + 10_000))?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: base,
    })?;

    // Identical re-observation does not append a spurious AliasesUpdated history entry
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD7)?,
        display_name: "Audit Host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-audit", base, Some(base + 10_000))?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: base + 1,
    })?;
    assert_eq!(store.identity_history(&t, &a1)?.len(), 1);

    // Fill identity history to exact MAX_HISTORY_PER_ASSET via distinct validity renewals
    for i in 1..MAX_HISTORY_PER_ASSET {
        let step = u64::try_from(i)?;
        let ts = base + 10 + step;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD8)?,
            display_name: "Audit Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-audit", base, Some(base + 20_000 + step))?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: ts,
        })?;
    }
    let full_hist = store.identity_history(&t, &a1)?;
    assert_eq!(full_hist.len(), MAX_HISTORY_PER_ASSET);
    assert_eq!(full_hist[1].action, IdentityHistoryAction::AliasesUpdated);
    assert!(full_hist[1].detail.contains("device-cert"));

    let last_ts = base + 10 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1;
    // Identical re-observation still succeeds when history is full (no history write needed)
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD9)?,
        display_name: "Audit Host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias(
            "cert-audit",
            base,
            Some(base + 20_000 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1),
        )?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: last_ts + 1,
    })?;

    // Mutating aliases when history is at MAX_HISTORY_PER_ASSET evicts the oldest entry
    // in FIFO ring-buffer order and advances identity_history_evicted_floor without bricking
    // subsequent identity updates.
    assert_eq!(store.identity_history_evicted_floor(&t, &a1)?, None);
    let first_hist_seq = store.identity_history(&t, &a1)?[0].event_seq;
    let ring_outcome = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xDA)?,
        display_name: "Ring Buffer Commit".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias(
                "cert-audit",
                base,
                Some(base + 20_000 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1),
            )?,
            weak_alias("tag", "ring-tag")?,
        ],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: last_ts + 5,
    })?;
    assert!(matches!(
        ring_outcome,
        CorrelationOutcome::MatchedExisting { .. }
    ));
    let wrapped = store.identity_history(&t, &a1)?;
    assert_eq!(wrapped.len(), MAX_HISTORY_PER_ASSET);
    assert_eq!(
        store.identity_history_evicted_floor(&t, &a1)?,
        Some(first_hist_seq)
    );
    let updated = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
    assert_eq!(updated.aliases.len(), 2);
    assert_eq!(updated.display_name, "Ring Buffer Commit");
    assert_eq!(updated.updated_at_unix, last_ts + 5);
    assert_eq!(updated.last_seen_unix, Some(last_ts + 5));
    Ok(())
}

#[test]
fn verified_external_id_alias_witness_guards_and_cross_tenant_rejection() -> TestResult {
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;
    let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let accept = test_verifier_context();
    let reject = fail_closed_verifiers();

    // Authoritative verification rejects nil tenant, weak authority, blank evidence, and rejecting verifier
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &nil_tenant,
            raw_auth_alias("cert-1", 100, None),
            "enroll-sig-01",
            &accept,
        ),
        Err(InventoryError::NilTenant)
    ));
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &t_a,
            raw_weak_alias("hostname", "ws-1"),
            "enroll-sig-01",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "alias.authority",
            ..
        })
    ));
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &t_a,
            raw_auth_alias("cert-1", 100, None),
            "   ",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "alias.auth_evidence_ref",
            ..
        })
    ));
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &t_a,
            raw_auth_alias("cert-1", 100, None),
            "wrong-ref",
            &accept,
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &t_a,
            raw_auth_alias("cert-1", 100, None),
            "enroll-sig-01",
            &reject,
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));

    let verified = VerifiedExternalIdAlias::verify_authoritative(
        &t_a,
        raw_auth_alias("cert-1", 100, Some(200)),
        "enroll-sig-01",
        &accept,
    )?;
    assert_eq!(verified.tenant_id(), &t_a);
    assert_eq!(verified.alias().value, "cert-1");
    assert!(verified.is_verified_authoritative());
    assert_eq!(verified.auth_evidence_ref(), Some("enroll-sig-01"));
    assert!(verified.is_active_at(150));
    assert!(!verified.is_active_at(200));

    // Weak wrapper rejects nil tenant and authoritative authority
    assert!(matches!(
        VerifiedExternalIdAlias::weak(&nil_tenant, raw_weak_alias("mac", "aa:bb:cc:dd:ee:ff")),
        Err(InventoryError::NilTenant)
    ));
    assert!(matches!(
        VerifiedExternalIdAlias::weak(&t_a, raw_auth_alias("cert-1", 100, None)),
        Err(InventoryError::InvalidField {
            field: "alias.authority",
            ..
        })
    ));
    let weak = VerifiedExternalIdAlias::weak(&t_a, raw_weak_alias("mac", "aa:bb:cc:dd:ee:ff"))?;
    assert!(!weak.is_verified_authoritative());
    assert_eq!(weak.auth_evidence_ref(), None);

    // Cross-tenant alias witness is rejected in both correlation and lifecycle reconciliation
    let (_clock, mut store) = clocked_store(200);
    let actor = principal("collector@hospital.example")?;
    let cross_alias = auth_alias_for(&t_b, "cert-other-tenant", 100, None)?;
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: asset_id(0xDB)?,
            display_name: "Cross Tenant Attempt".to_owned(),
            hostname: None,
            aliases: vec![cross_alias.clone()],
            actor: auth_requester_principal(&t_a, actor.clone())?,
            observed_at_unix: 150,
        }),
        Err(InventoryError::TenantMismatch)
    ));

    let pred = asset_id(0xDC)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t_a.clone(),
        proposed_asset_id: pred.clone(),
        display_name: "Pred".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-pred-valid", 100, None)?],
        actor: auth_requester_principal(&t_a, actor.clone())?,
        observed_at_unix: 150,
    })?;
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t_a.clone(),
            predecessor_asset_id: pred,
            successor_asset_id: asset_id(0xDD)?,
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "Succ".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![cross_alias],
            actor: auth_requester_principal(&t_a, actor)?,
            occurred_at_unix: 160,
            reason: "cross tenant alias rejected".to_owned(),
        }),
        Err(InventoryError::TenantMismatch)
    ));
    Ok(())
}

#[test]
fn quarantine_clearance_requires_verified_board_adjudication_and_prevents_replay_and_deadlock()
-> TestResult {
    let now = 1_700_006_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_other = tenant_b()?;
    let a1 = asset_id(0xB1)?;
    let a2 = asset_id(0xB2)?;
    let a3 = asset_id(0xB3)?;
    let actor = principal("secops@hospital.example")?;
    let board = principal("quarantine-board@hospital.example")?;
    let outsider = principal("outsider@hospital.example")?;
    let accept = test_verifier_context();

    // Verification field bounds and rejecting verifier
    assert_eq!(
        VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: TenantId::nil(),
                asset_id: a1.clone(),
                approval_id: "qc-nil".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 60,
                justification: "nil tenant".to_owned(),
            },
            "safety-adjudication-sig-nil",
            &accept,
        )
        .err(),
        Some(InventoryError::NilTenant)
    );
    assert!(matches!(
        VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: String::new(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 60,
                justification: "empty id".to_owned(),
            },
            "safety-adjudication-sig-empty-id",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "quarantine_clearance_adjudication.approval_id",
            ..
        })
    ));
    let _exact_qc_ttl = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "qc-exact-ttl".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::new(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
            justification: "exact max ttl".to_owned(),
        },
        "safety-adjudication-sig-exact-ttl",
        &accept,
    )?;
    assert!(matches!(
        VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-bad-ttl".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 1,
                justification: "bad ttl".to_owned(),
            },
            "safety-adjudication-sig-bad-ttl",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "quarantine_clearance_adjudication.expires_at_unix",
            ..
        })
    ));
    assert!(matches!(
        VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-rejected".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 60,
                justification: "reject verifier".to_owned(),
            },
            "safety-adjudication-sig-rejected",
            &fail_closed_verifiers(),
        ),
        Err(InventoryError::UnauthenticatedIngest)
    ));

    // Quarantine two assets a1 and a2 together via conflicting authoritative aliases
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "peer-1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-peer-1", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "peer-2".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-peer-2", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let conflict = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3,
        display_name: "conflict".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-peer-1", now - 60, None)?,
            auth_alias_for(&t, "ek-peer-2", now - 60, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    assert!(matches!(
        conflict,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));

    // Unbootstrapped tenant cannot clear quarantine
    let unboot_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a1,
        BTreeSet::from([a2.clone()]),
        actor.clone(),
        board.clone(),
        "before bootstrap",
        now,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "before bootstrap".to_owned(),
            adjudication: unboot_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    // Unauthorized approver rejected
    let outsider_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a1,
        BTreeSet::from([a2.clone()]),
        actor.clone(),
        outsider,
        "outsider",
        now,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "outsider".to_owned(),
            adjudication: outsider_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Self-approval (requested_by == approver) rejected at verification, and actor == approver rejected at store
    assert!(matches!(
        VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-self-verify".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
                requested_by: board.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 60,
                justification: "self approve".to_owned(),
            },
            "safety-adjudication-sig-self-verify",
            &accept,
        ),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let mismatched_actor_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a1,
        BTreeSet::from([a2.clone()]),
        actor.clone(),
        board.clone(),
        "actor mismatch",
        now,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, board.clone())?,
            occurred_at_unix: now,
            reason: "actor mismatch".to_owned(),
            adjudication: mismatched_actor_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Tenant mismatch and asset mismatch rejected
    let wrong_tenant_adj = verify_quarantine_clearance_adjudication(
        &t_other,
        &a1,
        BTreeSet::from([a2.clone()]),
        actor.clone(),
        board.clone(),
        "wrong tenant",
        now,
    )?;
    assert_eq!(
        store
            .clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: auth_requester_principal(&t, actor.clone())?,
                occurred_at_unix: now,
                reason: "wrong tenant".to_owned(),
                adjudication: wrong_tenant_adj,
            })
            .err(),
        Some(InventoryError::TenantMismatch)
    );
    let wrong_asset_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a2,
        BTreeSet::from([a1.clone()]),
        actor.clone(),
        board.clone(),
        "wrong asset",
        now,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong asset".to_owned(),
            adjudication: wrong_asset_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Expired and future adjudication windows rejected
    let expired_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "qc-expired-win".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now - 100,
            expires_at_unix: now,
            justification: "expired".to_owned(),
        },
        "safety-adjudication-sig-expired-win",
        &accept,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "expired".to_owned(),
            adjudication: expired_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    let future_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "qc-future-win".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 100,
            justification: "future".to_owned(),
        },
        "safety-adjudication-sig-future-win",
        &accept,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "future".to_owned(),
            adjudication: future_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Mismatched acknowledged_quarantine_peers fails closed
    let wrong_peers_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a1,
        BTreeSet::new(),
        actor.clone(),
        board.clone(),
        "missing peer",
        now,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "missing peer".to_owned(),
            adjudication: wrong_peers_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Sequential clearance of a1 (acknowledging {a2}) removes a1 from a2's remaining peer set,
    // allowing a2 to clear cleanly with {} without deadlock, while blocking replay of ID or auth ref.
    let clear_a1_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            approval_id: "qc-clear-a1".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "clear a1 with peer ack".to_owned(),
        },
        "safety-adjudication-sig-clear-a1",
        &accept,
    )?;
    let cleared_a1 = store.clear_quarantine(ClearQuarantineRequest {
        tenant_id: t.clone(),
        asset_id: a1,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "verified hardware a1".to_owned(),
        adjudication: clear_a1_adj,
    })?;
    assert_eq!(cleared_a1.lifecycle_state, AssetLifecycleState::Active);

    // Replay of approval_id fails closed
    let replay_id_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a2.clone(),
            approval_id: "qc-clear-a1".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::new(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "replay id".to_owned(),
        },
        "safety-adjudication-sig-fresh-ref-1",
        &accept,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a2.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay id".to_owned(),
            adjudication: replay_id_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Replay of auth_evidence_ref fails closed
    let replay_ref_adj = VerifiedQuarantineClearanceAdjudication::verify(
        QuarantineClearanceAdjudication {
            tenant_id: t.clone(),
            asset_id: a2.clone(),
            approval_id: "qc-clear-a2-fresh-id".to_owned(),
            acknowledged_quarantine_peers: BTreeSet::new(),
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "replay ref".to_owned(),
        },
        "safety-adjudication-sig-clear-a1",
        &accept,
    )?;
    assert!(matches!(
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a2.clone(),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "replay ref".to_owned(),
            adjudication: replay_ref_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Fresh clearance of a2 with empty remaining peer set succeeds
    let clear_a2_adj = verify_quarantine_clearance_adjudication(
        &t,
        &a2,
        BTreeSet::new(),
        actor.clone(),
        board,
        "clear a2 after a1 resolved",
        now,
    )?;
    let cleared_a2 = store.clear_quarantine(ClearQuarantineRequest {
        tenant_id: t.clone(),
        asset_id: a2,
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: now,
        reason: "verified hardware a2".to_owned(),
        adjudication: clear_a2_adj,
    })?;
    assert_eq!(cleared_a2.lifecycle_state, AssetLifecycleState::Active);
    Ok(())
}

#[test]
fn quarantined_merge_adjudication_and_canonical_alias_index_guards() -> TestResult {
    let now = 1_797_130_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let actor = principal("operator@hospital.example")?;
    let other_actor = principal("second-op@hospital.example")?;
    let board = principal("safety-board@hospital.example")?;
    let outsider = principal("outsider@hospital.example")?;
    let a1 = asset_id(0xC1)?;
    let a2 = asset_id(0xC2)?;
    let a3 = asset_id(0xC3)?;

    store.provision_tenant(&t)?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;

    // 1. Strict canonical namespace enforcement rejects mixed-case / padded evasion attempts
    //    without mutating signed payloads, while canonical aliases correlate identically.
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "ns-node-1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-canon-1", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let mixed_ns_raw = ExternalIdAlias {
        issuer: "munio-ca".to_owned(),
        realm: "prod".to_owned(),
        namespace: " Device-Cert ".to_owned(),
        value: "ek-canon-1".to_owned(),
        uniqueness_scope: AliasUniquenessScope::TenantWide,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: 10_000,
        valid_from_unix: now - 30,
        valid_until_unix: None,
    };
    assert!(matches!(
        VerifiedExternalIdAlias::verify_authoritative(
            &t,
            mixed_ns_raw,
            "alias-sig-canon",
            &TEST_VERIFIER_CONTEXT,
        ),
        Err(InventoryError::InvalidField {
            field: "alias.namespace",
            ..
        })
    ));
    let canonical_raw = ExternalIdAlias {
        issuer: "munio-ca".to_owned(),
        realm: "prod".to_owned(),
        namespace: "device-cert".to_owned(),
        value: "ek-canon-1".to_owned(),
        uniqueness_scope: AliasUniquenessScope::TenantWide,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: 10_000,
        valid_from_unix: now - 30,
        valid_until_unix: None,
    };
    let canonical_verified = VerifiedExternalIdAlias::verify_authoritative(
        &t,
        canonical_raw,
        "alias-sig-canon",
        &TEST_VERIFIER_CONTEXT,
    )?;
    assert_eq!(canonical_verified.alias().namespace, "device-cert");
    let matched = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xC9)?,
        display_name: "ns-node-1-dup".to_owned(),
        hostname: None,
        aliases: vec![canonical_verified],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    assert_eq!(
        matched,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone(),
        }
    );

    // 2. VerifiedMergeAdjudication::verify input validation and signature verification
    let accept = test_verifier_context();
    let valid_merge_adj = MergeAdjudication {
        tenant_id: t.clone(),
        approval_id: "merge-adj-01".to_owned(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2.clone()]),
        acknowledged_quarantined_assets: BTreeSet::from([a1.clone(), a2.clone()]),
        acknowledged_quarantine_peers: BTreeSet::from([a1.clone(), a2.clone()]),
        requested_by: actor.clone(),
        approver: board.clone(),
        issued_at_unix: now,
        expires_at_unix: now + 300,
        justification: "verified hardware identity merge".to_owned(),
    };
    assert_eq!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                tenant_id: nil_t,
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                retired_asset_ids: BTreeSet::new(),
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "merge_adjudication.retired_asset_ids",
            ..
        })
    ));
    assert!(matches!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                retired_asset_ids: BTreeSet::from([a1.clone()]),
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "merge_adjudication.retired_asset_ids",
            ..
        })
    ));
    assert!(matches!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                justification: "   ".to_owned(),
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "merge_adjudication.justification",
            ..
        })
    ));
    assert!(matches!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                approver: actor.clone(),
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 1,
                ..valid_merge_adj.clone()
            },
            "sig-merge-1",
            &accept,
        ),
        Err(InventoryError::InvalidField {
            field: "merge_adjudication.expires_at_unix",
            ..
        })
    ));
    assert_eq!(
        VerifiedMergeAdjudication::verify(
            valid_merge_adj.clone(),
            "sig-merge-1",
            &fail_closed_verifiers(),
        ),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 3. Quarantine a1 & a2 via collision, then verify quarantined merge guards
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "ns-node-2".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-canon-2", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "ns-collision".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-canon-1", now, None)?,
            auth_alias_for(&t, "ek-canon-2", now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;

    // Missing merge_adjudication fails closed
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "unadjudicated quarantine merge".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Wrong tenant, wrong peers, unauthorized approver, mismatched requested_by, expired all fail closed
    let wrong_tenant_merge = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            tenant_id: t_b,
            ..valid_merge_adj.clone()
        },
        "sig-merge-wt",
        &accept,
    )?;
    assert_eq!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "wrong tenant".to_owned(),
            merge_adjudication: Some(wrong_tenant_merge),
            safety_reconciliation: None,
        }),
        Err(InventoryError::TenantMismatch)
    );

    let wrong_peers_merge = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            acknowledged_quarantine_peers: BTreeSet::from([a1.clone()]),
            ..valid_merge_adj.clone()
        },
        "sig-merge-wp",
        &accept,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "missing quarantine peer".to_owned(),
            merge_adjudication: Some(wrong_peers_merge),
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let unauth_merge = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            approver: outsider,
            ..valid_merge_adj.clone()
        },
        "sig-merge-unauth",
        &accept,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "unauthorized approver".to_owned(),
            merge_adjudication: Some(unauth_merge),
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    let mismatched_req_merge = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            requested_by: other_actor,
            ..valid_merge_adj.clone()
        },
        "sig-merge-mismatched-req",
        &accept,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "mismatched requester".to_owned(),
            merge_adjudication: Some(mismatched_req_merge),
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Valid merge adjudication succeeds and carries ek-canon-2 into a1's authoritative alias index
    let good_merge = VerifiedMergeAdjudication::verify(valid_merge_adj, "sig-merge-good", &accept)?;
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "adjudicated quarantine merge".to_owned(),
        merge_adjudication: Some(good_merge),
        safety_reconciliation: None,
    })?;
    assert_eq!(merged.lifecycle_state, AssetLifecycleState::Active);

    // Correlation using carried alias ek-canon-2 resolves cleanly to survivor a1 via O(1) index
    let corr_carried = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xCA)?,
        display_name: "post-merge-obs".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-canon-2", now, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    assert_eq!(
        corr_carried,
        CorrelationOutcome::MatchedExisting {
            asset_id: a1.clone(),
        }
    );

    // Replay of merge-adj-01 approval_id or sig-merge-good on another quarantined pair fails closed
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "ns-node-3".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-canon-3", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xCB)?,
        display_name: "ns-collision-2".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias_for(&t, "ek-canon-1", now, None)?,
            auth_alias_for(&t, "ek-canon-3", now, None)?,
        ],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let replay_merge_id = VerifiedMergeAdjudication::verify(
        MergeAdjudication {
            tenant_id: t.clone(),
            approval_id: "merge-adj-01".to_owned(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a3.clone()]),
            acknowledged_quarantined_assets: BTreeSet::from([a1.clone(), a3.clone()]),
            acknowledged_quarantine_peers: BTreeSet::from([a1.clone(), a3.clone()]),
            requested_by: actor.clone(),
            approver: board,
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "replayed merge approval id".to_owned(),
        },
        "sig-merge-fresh-2",
        &accept,
    )?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1,
            retired_asset_ids: BTreeSet::from([a3]),
            carry_aliases: false,
            actor: auth_requester_principal(&t, actor)?,
            occurred_at_unix: now,
            reason: "replayed merge id".to_owned(),
            merge_adjudication: Some(replay_merge_id),
            safety_reconciliation: None,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    Ok(())
}

#[test]
fn alias_value_canonicalization_strict_validation_and_interval_edges() -> TestResult {
    // 1. Hostname / FQDN / DNS canonicalization & invalid label guards
    assert_eq!(
        ExternalIdAlias::canonicalize_value("hostname", "Web-01.Hospital.Example.")?,
        "web-01.hospital.example"
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("fqdn", "NODE-A.CLINIC.TEST")?,
        "node-a.clinic.test"
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("dns-name", "api-01.example.")?,
        "api-01.example"
    );
    let exact_253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(exact_253.len(), 253);
    assert_eq!(
        ExternalIdAlias::canonicalize_value("hostname", &exact_253)?,
        exact_253
    );
    for bad_host in [
        ".",
        "-leading.example",
        "trailing-.example",
        "empty..label.example",
        "bad_char.example",
        &"a".repeat(64),
        &format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        ),
    ] {
        assert!(matches!(
            ExternalIdAlias::canonicalize_value("hostname", bad_host),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
    }

    // 2. MAC address canonicalization (colon, hyphen, Cisco dot, bare hex) & invalid guards
    for valid_mac in [
        "AA:BB:CC:DD:EE:FF",
        "aa-bb-cc-dd-ee-ff",
        "AABB.CCDD.EEFF",
        "aabbccddeeff",
    ] {
        assert_eq!(
            ExternalIdAlias::canonicalize_value("mac", valid_mac)?,
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            ExternalIdAlias::canonicalize_value("mac-address", valid_mac)?,
            "aa:bb:cc:dd:ee:ff"
        );
    }
    for bad_mac in [
        "aa:bb",
        "aa:bb-cc:dd:ee:ff",
        "aabb.ccddxeeff",
        "aabbxccdd.eeff",
        "zz:bb:cc:dd:ee:ff",
        "aabbccddeefg",
    ] {
        assert!(matches!(
            ExternalIdAlias::canonicalize_value("mac", bad_mac),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
    }

    // 3. IPv4 / IPv6 canonicalization & invalid guards
    assert_eq!(
        ExternalIdAlias::canonicalize_value("ip", "10.20.30.40")?,
        "10.20.30.40"
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("ip-address", "2001:0db8:0000:0000::1")?,
        "2001:db8::1"
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("ip", "::ffff:192.0.2.10")?,
        "192.0.2.10"
    );
    assert!(matches!(
        ExternalIdAlias::canonicalize_value("ip", "999.0.0.1"),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));

    // 4. UUID / SMBIOS UUID canonicalization & invalid guards
    assert_eq!(
        ExternalIdAlias::canonicalize_value("uuid", "550E8400-E29B-41D4-A716-446655440000")?,
        "550e8400-e29b-41d4-a716-446655440000"
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("smbios-uuid", "550E8400-E29B-41D4-A716-446655440000")?,
        "550e8400-e29b-41d4-a716-446655440000"
    );
    for bad_uuid in [
        "550e8400e29b41d4a716446655440000",
        "550e8400-e29b-41d4-a716-44665544000g",
        "550e8400_e29b-41d4-a716-446655440000",
    ] {
        assert!(matches!(
            ExternalIdAlias::canonicalize_value("uuid", bad_uuid),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
    }

    // 5. Thumbprint canonicalization & invalid guards: one canonical `sha256:<64-lower-hex>` form
    let hex_64_upper = "AABBCCDD00112233445566778899AABBCCDDEEFF00112233445566778899AABB";
    let hex_64_lower = "aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb";
    let expected_canonical = format!("sha256:{hex_64_lower}");
    assert_eq!(
        ExternalIdAlias::canonicalize_value(
            "device-cert-thumbprint",
            &format!("SHA256:{hex_64_upper}"),
        )?,
        expected_canonical
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("device-cert-thumbprint", hex_64_upper)?,
        expected_canonical
    );
    assert_eq!(
        ExternalIdAlias::canonicalize_value("tpm-ek-sha256", hex_64_lower)?,
        expected_canonical
    );
    // Unprefixed raw 64-hex fails `ExternalIdAlias::validate()` because canonical form requires `sha256:`.
    let unprefixed_tp = raw_weak_alias("device-cert-thumbprint", hex_64_lower);
    assert!(matches!(
        unprefixed_tp.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));
    // Canonical `sha256:<64-lower-hex>` passes validation and matches collision_key.
    let canonical_tp = raw_weak_alias("device-cert-thumbprint", &expected_canonical);
    canonical_tp.validate()?;
    assert_eq!(
        canonical_tp.collision_key(),
        AliasCollisionKey::IssuerRealm {
            issuer: "dhcp-sensor".to_owned(),
            realm: "campus-east".to_owned(),
            namespace: "device-cert-thumbprint".to_owned(),
            value: expected_canonical,
        }
    );
    for bad_tp in [
        "sha256:",
        "abc",
        "sha256:aabbccdd",
        "deadbeef",
        "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "sha256:aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb00",
    ] {
        assert!(matches!(
            ExternalIdAlias::canonicalize_value("device-cert-thumbprint", bad_tp),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
    }

    // 6. Unrecognized namespace preserves trimmed opaque value
    assert_eq!(
        ExternalIdAlias::canonicalize_value("serial", " SN-9941 ")?,
        "SN-9941"
    );

    // 7. ExternalIdAlias::validate rejects padded value and non-canonical value
    let mut padded = raw_weak_alias("serial", " padded ");
    assert!(matches!(
        padded.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));
    padded.namespace = "mac".to_owned();
    padded.value = "AA:BB:CC:DD:EE:FF".to_owned();
    assert!(matches!(
        padded.validate(),
        Err(InventoryError::InvalidField {
            field: "alias.value",
            ..
        })
    ));

    // 8. Empty validity intervals never overlap on either side
    let empty_a = ExternalIdAlias {
        issuer: "munio-ca".to_owned(),
        realm: "prod".to_owned(),
        namespace: "device-cert".to_owned(),
        value: "ek-empty".to_owned(),
        uniqueness_scope: AliasUniquenessScope::TenantWide,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: 10_000,
        valid_from_unix: 100,
        valid_until_unix: Some(100),
    };
    let active_b = ExternalIdAlias {
        valid_until_unix: Some(200),
        ..empty_a.clone()
    };
    assert!(!empty_a.intervals_overlap(&active_b));
    assert!(!active_b.intervals_overlap(&empty_a));

    // 9. StoredAssetView::tenant_id accessor reflects persisted owning tenant
    let t = tenant_a()?;
    let a1 = asset_id(0xD5)?;
    let actor = principal("collector@hospital.example")?;
    let (_clock, mut store) = clocked_store(500);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "view-check".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-view-1", 400, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: 500,
    })?;
    let view = store
        .get_asset_view(&t, &a1)?
        .ok_or(InventoryError::AssetNotFound(a1.to_string()))?;
    assert_eq!(view.tenant_id(), &t);

    // 10. Active-preserving lifecycle reconciliation keeps predecessor's authoritative alias
    //     indexed, whereas inactive transitions deindex it.
    let a_vdi_succ = asset_id(0xD6)?;
    let _ = store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
        tenant_id: t.clone(),
        kind: LifecycleReconciliationKind::VdiPoolMember,
        predecessor_asset_id: a1.clone(),
        successor_asset_id: a_vdi_succ,
        successor_display_name: "vdi-member".to_owned(),
        successor_hostname: None,
        successor_aliases: vec![auth_alias_for(&t, "ek-vdi-succ", 500, None)?],
        actor: auth_requester_principal(&t, principal("collector@hospital.example")?)?,
        occurred_at_unix: 500,
        reason: "vdi pool spawn keeps predecessor active".to_owned(),
    })?;
    let still_matched = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0xD7)?,
        display_name: "re-observe-pred".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-view-1", 500, None)?],
        actor: auth_requester_principal(&t, principal("collector@hospital.example")?)?,
        observed_at_unix: 500,
    })?;
    assert_eq!(
        still_matched,
        CorrelationOutcome::MatchedExisting { asset_id: a1 }
    );
    Ok(())
}
