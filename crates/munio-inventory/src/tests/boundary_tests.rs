use super::*;

#[test]
fn edge_cases_validation_and_error_paths() -> TestResult {
    use crate::{AssetQueryView, evaluate_dynamic_group, evaluate_saved_query};

    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let missing_tenant = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
    let empty_grp_tenant = TenantId::parse("44444444-4444-4444-8444-444444444444")?;
    let nil_t = TenantId::nil();
    let actor = principal("auditor@hospital.example")?;
    let now = 1_796_206_400u64; // 2026-12-02T10:13:20Z

    // 1. OpenGraph export/import validation and error matrix
    let empty_doc = OpenGraphDocument {
        tenant_id: nil_t.clone(),
        nodes: Vec::new(),
        edges: Vec::new(),
    };
    assert!(matches!(
        export_opengraph_json(&empty_doc),
        Err(InventoryError::NilTenant)
    ));

    let valid_node = OpenGraphNode {
        id: "service:svc-a".to_owned(),
        kinds: BTreeSet::from(["service".to_owned()]),
        properties: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
    };
    assert!(matches!(
        export_opengraph_json(&OpenGraphDocument {
            tenant_id: t1.clone(),
            nodes: vec![valid_node.clone(), valid_node.clone()],
            edges: Vec::new(),
        }),
        Err(InventoryError::DuplicateEntity {
            kind: "opengraph-node",
            ..
        })
    ));

    let valid_node_b = OpenGraphNode {
        id: "service:svc-b".to_owned(),
        kinds: BTreeSet::from(["service".to_owned()]),
        properties: BTreeMap::new(),
    };
    let valid_edge = Relationship {
        tenant_id: t1.clone(),
        edge_id: "edge-1".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Service("svc-a".to_owned()),
        target: RelationshipEndpoint::Service("svc-b".to_owned()),
        evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
        observed_at_unix: now,
    };
    let mut wrong_tenant_edge = valid_edge.clone();
    wrong_tenant_edge.tenant_id = t2.clone();
    assert!(matches!(
        export_opengraph_json(&OpenGraphDocument {
            tenant_id: t1.clone(),
            nodes: vec![valid_node.clone(), valid_node_b.clone()],
            edges: vec![wrong_tenant_edge],
        }),
        Err(InventoryError::TenantMismatch)
    ));
    assert!(matches!(
        export_opengraph_json(&OpenGraphDocument {
            tenant_id: t1.clone(),
            nodes: vec![valid_node.clone(), valid_node_b.clone()],
            edges: vec![valid_edge.clone(), valid_edge.clone()],
        }),
        Err(InventoryError::DuplicateEntity {
            kind: "relationship",
            ..
        })
    ));
    let mut overflow_edge = valid_edge;
    overflow_edge.observed_at_unix = u64::MAX;
    assert!(matches!(
        export_opengraph_json(&OpenGraphDocument {
            tenant_id: t1.clone(),
            nodes: vec![valid_node, valid_node_b],
            edges: vec![overflow_edge],
        }),
        Err(InventoryError::InvalidField {
            field: "relationship.observed_at_unix",
            ..
        })
    ));

    let t1s = t1.as_str();
    let bad_imports = [
        format!(
            r#"{{"schema_version":"opengraph/2.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
        ),
        r#"{"schema_version":"opengraph/1.0","tenant_id":"not-a-uuid","graph":{"nodes":[],"edges":[]}}"#
            .to_owned(),
        format!(r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}"}}"#),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[123],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":"bad","properties":{{}}}}],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":[1],"properties":{{}}}}],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":[]}}],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{"k":5}}}}],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}},{{"id":"n1","kinds":["asset"],"properties":{{}}}}],"edges":[]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[42]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":"bad","observed_at_unix":1}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":[9],"observed_at_unix":1}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":"nope"}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":-5}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":1}},{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"unprefixed-a","kinds":["service"],"properties":{{}}}},{{"id":"unprefixed-b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"unprefixed-a","target":"unprefixed-b","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
        ),
        format!(
            r#"{{"schema_version":123,"tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
        ),
    ];
    for raw in &bad_imports {
        assert!(
            import_opengraph_json(&t1, raw).is_err(),
            "expected OpenGraph import rejection for {raw}"
        );
    }

    // 2. SavedQuery and DynamicGroup direct validation, cross-tenant, depth, scan, non-match, and truncation
    let bad_q = SavedQuery {
        tenant_id: nil_t.clone(),
        query_id: "q-nil".to_owned(),
        name: "Nil".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
    };
    assert!(matches!(bad_q.validate(), Err(InventoryError::NilTenant)));

    let (_clock, mut store) = clocked_store(now + 20);
    let a1 = asset_id(0x71)?;
    let a2 = asset_id(0x72)?;
    let a_other = asset_id(0x73)?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t1.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Host One".to_owned(),
        hostname: Some("h1.hospital.example".to_owned()),
        aliases: vec![auth_alias("h1-tpm", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t1.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "Host Two".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("h2-tpm", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t2.clone(),
        proposed_asset_id: a_other.clone(),
        display_name: "Other Tenant Host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t2, "other-tpm", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let asset_t1_1 = store.get_asset_view(&t1, &a1)?.ok_or("missing a1")?;
    let asset_t1_2 = store.get_asset_view(&t1, &a2)?.ok_or("missing a2")?;
    let asset_t2 = store
        .get_asset_view(&t2, &a_other)?
        .ok_or("missing a_other")?;
    let prof_1 = sample_profile(
        t1.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let prof_2 = sample_profile(
        t1.clone(),
        a2.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let empty_rels = BTreeSet::new();

    let cross_view = AssetQueryView::new(&asset_t2, None, None, &empty_rels)?;
    let valid_q = SavedQuery {
        tenant_id: t1.clone(),
        query_id: "q-ok".to_owned(),
        name: "Valid".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
    };
    assert!(matches!(
        evaluate_saved_query(&valid_q, &[cross_view], now, 300),
        Err(InventoryError::TenantMismatch)
    ));

    let mut grp = DynamicGroup {
        tenant_id: nil_t,
        group_id: "grp-test".to_owned(),
        name: "Test".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
        purpose: GroupPurpose::Campaign,
    };
    assert!(matches!(
        evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
        Err(InventoryError::NilTenant)
    ));
    grp.tenant_id = t1.clone();
    grp.predicate = QueryPredicate::Not(Box::new(QueryPredicate::Not(Box::new(
        QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
    ))));
    grp.limits.max_predicate_depth = 1;
    assert!(matches!(
        evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            ..
        })
    ));
    grp.limits = default_limits();
    grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
    assert!(matches!(
        evaluate_dynamic_group(&grp, &[cross_view], &BTreeSet::new(), now, 300),
        Err(InventoryError::TenantMismatch)
    ));
    let views = [
        AssetQueryView::new(&asset_t1_1, Some(&prof_1), None, &empty_rels)?,
        AssetQueryView::new(&asset_t1_2, Some(&prof_2), None, &empty_rels)?,
    ];
    grp.limits.max_nodes_scanned = 1;
    assert!(matches!(
        evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "nodes_scanned",
            ..
        })
    ));
    grp.limits = default_limits();
    grp.limits.max_results = 1;
    let trunc_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
    assert!(trunc_diff.truncated);
    assert_eq!(trunc_diff.members.len(), 1);
    grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Retired);
    let non_match_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
    assert!(non_match_diff.members.is_empty());

    // 3. Snapshot validation, leap-year calendar edge cases, and evidence asset_id mismatch
    assert!(
        BootChainFacts {
            uefi_enabled: true,
            secure_boot_enabled: true,
            db_2011_ca_present: false,
            db_2023_ca_present: true,
            sbat_level: Some("\n".to_owned()),
            tpm_version: None,
            measured_boot_verified: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        BootChainFacts {
            uefi_enabled: true,
            secure_boot_enabled: true,
            db_2011_ca_present: false,
            db_2023_ca_present: true,
            sbat_level: Some("sbat-1".to_owned()),
            tpm_version: Some(String::new()),
            measured_boot_verified: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        VirtualizationLineage {
            kind: VirtualizationKind::VirtualMachine,
            hypervisor: Some("\t".to_owned()),
            pool_id: None,
            template_id: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        VirtualizationLineage {
            kind: VirtualizationKind::VdiNonPersistent,
            hypervisor: Some("kvm".to_owned()),
            pool_id: Some("INVALID POOL".to_owned()),
            template_id: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        VirtualizationLineage {
            kind: VirtualizationKind::VdiNonPersistent,
            hypervisor: Some("kvm".to_owned()),
            pool_id: Some("pool-1".to_owned()),
            template_id: Some("INVALID TMPL".to_owned()),
        }
        .validate()
        .is_err()
    );

    // Leap year & 30-day & invalid RFC 3339 timestamps
    for (ts, expected_unix) in [
        ("2024-02-29T00:00:00Z", Some(1_709_164_800u64)),
        ("2000-02-29T00:00:00Z", Some(951_782_400u64)),
        ("2026-04-30T12:00:00Z", Some(1_777_550_400u64)),
        ("2026-02-28T12:00:00Z", Some(1_772_280_000u64)),
        ("2100-02-29T00:00:00Z", None),
        ("2026-02-29T00:00:00Z", None),
        ("2026-04-31T00:00:00Z", None),
        ("1969-12-31T23:59:59Z", None),
        ("2026-13-01T00:00:00Z", None),
        ("2026-01-00T00:00:00Z", None),
        ("2026-01-01T24:00:00Z", None),
        ("2026-01-01T00:60:00Z", None),
        ("2026-01-01T00:00:60Z", None),
        ("202a-01-01T00:00:00Z", None),
        ("2026-01-01 00:00:00Z", None),
    ] {
        let snap = sample_snapshot(
            t1.clone(),
            a1.clone(),
            "snap-ts",
            ts,
            expected_unix.unwrap_or(now),
            "linux",
            Vec::new(),
        )?;
        if expected_unix.is_some() {
            assert!(snap.validate().is_ok(), "expected valid RFC3339 {ts}");
        } else {
            assert!(snap.validate().is_err(), "expected invalid RFC3339 {ts}");
        }
    }

    let snap_a1 = auth_snapshot(sample_snapshot(
        t1.clone(),
        a1.clone(),
        "snap-a1",
        "2026-12-02T10:13:20Z",
        now,
        "linux",
        Vec::new(),
    )?)?;
    let sig = test_evidence_signature()?;
    let verifier = accepting_evidence_verifier();
    assert!(matches!(
        project_snapshot_to_ocsf(
            &asset_t1_2,
            &snap_a1,
            AuthoritySource::Server,
            &sig,
            &verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "snapshot.asset_id",
            ..
        })
    ));
    let snap_a2 = auth_snapshot(sample_snapshot(
        t1.clone(),
        a2.clone(),
        "snap-a2",
        "2026-12-02T10:13:20Z",
        now,
        "linux",
        Vec::new(),
    )?)?;
    let ocsf_no_host = project_snapshot_to_ocsf(
        &asset_t1_2,
        &snap_a2,
        AuthoritySource::Server,
        &sig,
        &verifier,
    )?;
    assert_eq!(ocsf_no_host.manifest.class_uid, Some(5001));

    // 4. Repository error paths (unknown tenants/assets, quarantined/inactive guards, merge/split/reconcile edges)
    let missing_asset = asset_id(0x79)?;
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t1.clone(),
            predecessor_asset_id: a1.clone(),
            successor_asset_id: a2.clone(),
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "Dup".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("dup-tpm", now, None)?],
            actor: actor.clone(),
            occurred_at_unix: now + 1,
            reason: "dup successor".to_owned(),
        }),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t1.clone(),
            predecessor_asset_id: missing_asset.clone(),
            successor_asset_id: asset_id(0x7a)?,
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "New".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("new-tpm", now, None)?],
            actor: actor.clone(),
            occurred_at_unix: now + 1,
            reason: "missing pred".to_owned(),
        }),
        Err(InventoryError::AssetNotFound(_))
    ));

    // Merge errors: unknown tenant, unknown survivor, unknown retired, carry_aliases cap
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: missing_tenant.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&missing_tenant, actor.clone())?,
            occurred_at_unix: now + 2,
            reason: "missing tenant".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t1.clone(),
            survivor_asset_id: missing_asset.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t1, actor.clone())?,
            occurred_at_unix: now + 2,
            reason: "missing survivor".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t1.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([missing_asset.clone()]),
            carry_aliases: false,
            actor: auth_requester_principal(&t1, actor.clone())?,
            occurred_at_unix: now + 2,
            reason: "missing retired".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::AssetNotFound(_))
    ));

    // Merge with carry_aliases = true exceeding MAX_ALIASES_PER_ASSET
    let a_full_1 = asset_id(0x81)?;
    let a_full_2 = asset_id(0x82)?;
    let aliases_1: Vec<VerifiedExternalIdAlias> = (0..MAX_ALIASES_PER_ASSET)
        .map(|idx| auth_alias(&format!("a1-{idx}"), now, None))
        .collect::<Result<Vec<_>, _>>()?;
    let aliases_2 = vec![auth_alias("a2-extra", now, None)?];
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t1.clone(),
        proposed_asset_id: a_full_1.clone(),
        display_name: "Full 1".to_owned(),
        hostname: None,
        aliases: aliases_1,
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t1.clone(),
        proposed_asset_id: a_full_2.clone(),
        display_name: "Full 2".to_owned(),
        hostname: None,
        aliases: aliases_2,
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    assert!(matches!(
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t1.clone(),
            survivor_asset_id: a_full_1,
            retired_asset_ids: BTreeSet::from([a_full_2]),
            carry_aliases: true,
            actor: auth_requester_principal(&t1, actor.clone())?,
            occurred_at_unix: now + 3,
            reason: "overflow aliases".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "asset.aliases",
            ..
        })
    ));
    // Merge a2 into a1 with carry_aliases = true succeeds and retires a2
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t1.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2.clone()]),
        carry_aliases: true,
        actor: auth_requester_principal(&t1, actor.clone())?,
        occurred_at_unix: now + 4,
        reason: "carry aliases".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert_eq!(merged.aliases.len(), 2);

    // Inactive asset guards for snapshot and safety evaluation (a2 is now Retired)
    assert!(matches!(
        store.ingest_snapshot(snap_a2),
        Err(InventoryError::AssetInactive(_))
    ));
    let auth_actor_t1 = auth_requester_principal(&t1, actor.clone())?;
    let passive_gates_a2 = valid_execution_gates(&t1, &a2, &auth_actor_t1, "inventory-read", now)?;
    let passive_req = SafetyEvaluationRequest {
        tenant_id: &t1,
        asset_id: &a2,
        requester: &auth_actor_t1,
        action_id: "inventory-read",
        management_path: ManagementPath::Agent,
        intrusion: ActionIntrusion::PassiveObserve,
        target_selection: TargetSelection::NamedAsset,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: None,
        execution_gates: Some(&passive_gates_a2),
    };
    assert!(matches!(
        store.evaluate_asset_safety(passive_req),
        Err(InventoryError::AssetInactive(_))
    ));

    // Split error matrix
    let sample_key = AliasCollisionKey::TenantWide {
        namespace: "device-cert".to_owned(),
        value: "k".to_owned(),
    };
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t1.clone(),
            source_asset_id: a1.clone(),
            new_asset_id: a1.clone(),
            new_display_name: "Same".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([sample_key.clone()]),
            actor: actor.clone(),
            occurred_at_unix: now + 6,
            reason: "same id".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t1.clone(),
            source_asset_id: a1.clone(),
            new_asset_id: asset_id(0x83)?,
            new_display_name: "Empty".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::new(),
            actor: actor.clone(),
            occurred_at_unix: now + 6,
            reason: "empty keys".to_owned(),
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: missing_tenant.clone(),
            source_asset_id: a1.clone(),
            new_asset_id: asset_id(0x83)?,
            new_display_name: "MissingT".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([sample_key.clone()]),
            actor: actor.clone(),
            occurred_at_unix: now + 6,
            reason: "missing tenant".to_owned(),
        }),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t1.clone(),
            source_asset_id: a1.clone(),
            new_asset_id: a2,
            new_display_name: "DupNew".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([sample_key.clone()]),
            actor: actor.clone(),
            occurred_at_unix: now + 6,
            reason: "dup new".to_owned(),
        }),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));
    assert!(matches!(
        store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t1.clone(),
            source_asset_id: missing_asset.clone(),
            new_asset_id: asset_id(0x83)?,
            new_display_name: "MissingSrc".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([sample_key]),
            actor: actor.clone(),
            occurred_at_unix: now + 6,
            reason: "missing src".to_owned(),
        }),
        Err(InventoryError::AssetNotFound(_))
    ));

    // Quarantine guards on reconcile, ingest_snapshot, and evaluate_asset_safety
    let q_out = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t1.clone(),
        proposed_asset_id: asset_id(0x84)?,
        display_name: "Colliding".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("a1-0", now + 7, None)?,
            auth_alias("h1-tpm", now + 7, None)?,
        ],
        actor: actor.clone(),
        observed_at_unix: now + 7,
    })?;
    assert!(matches!(
        q_out,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));
    assert!(matches!(
        store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t1.clone(),
            predecessor_asset_id: a1.clone(),
            successor_asset_id: asset_id(0x85)?,
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "QPred".to_owned(),
            successor_hostname: None,
            successor_aliases: vec![auth_alias("q-pred-tpm", now + 8, None)?],
            actor: actor.clone(),
            occurred_at_unix: now + 8,
            reason: "quarantined pred".to_owned(),
        }),
        Err(InventoryError::AssetQuarantined(_))
    ));
    assert!(matches!(
        store.ingest_snapshot(snap_a1),
        Err(InventoryError::AssetQuarantined(_))
    ));
    let q_gates_a1 = valid_execution_gates(&t1, &a1, &auth_actor_t1, "inventory-read", now)?;
    let q_safety_req = SafetyEvaluationRequest {
        tenant_id: &t1,
        asset_id: &a1,
        requester: &auth_actor_t1,
        action_id: "inventory-read",
        management_path: ManagementPath::Agent,
        intrusion: ActionIntrusion::PassiveObserve,
        target_selection: TargetSelection::NamedAsset,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: None,
        execution_gates: Some(&q_gates_a1),
    };
    assert!(matches!(
        store.evaluate_asset_safety(q_safety_req),
        Err(InventoryError::AssetQuarantined(_))
    ));

    // Missing tenant & missing asset guards for clear_quarantine, ingest_snapshot, upsert_safety_profile, evaluate_asset_safety
    assert!(matches!(
        clear_quarantine_adjudicated(
            &mut store,
            &missing_tenant,
            &a1,
            actor.clone(),
            now + 9,
            "ok",
            BTreeSet::new(),
        ),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        clear_quarantine_adjudicated(
            &mut store,
            &t1,
            &missing_asset,
            actor.clone(),
            now + 9,
            "ok",
            BTreeSet::new(),
        ),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.ingest_snapshot(auth_snapshot(sample_snapshot(
            missing_tenant.clone(),
            a1.clone(),
            "s-mt",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.ingest_snapshot(auth_snapshot(sample_snapshot(
            t1.clone(),
            missing_asset.clone(),
            "s-ma",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?),
        Err(InventoryError::AssetNotFound(_))
    ));
    let mt_prof_req = profile_update_request(
        &store,
        sample_profile(
            missing_tenant.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        ),
        actor.clone(),
        now + 9,
        Some(principal("safety-approver@hospital.example")?),
    )?;
    assert!(matches!(
        store.upsert_safety_profile(mt_prof_req),
        Err(InventoryError::AssetNotFound(_))
    ));
    let ma_prof_req = profile_update_request(
        &store,
        sample_profile(
            t1.clone(),
            missing_asset.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        ),
        actor.clone(),
        now + 9,
        Some(principal("safety-approver@hospital.example")?),
    )?;
    assert!(matches!(
        store.upsert_safety_profile(ma_prof_req),
        Err(InventoryError::AssetNotFound(_))
    ));
    let auth_actor_mt = auth_requester_principal(&missing_tenant, actor.clone())?;
    let mt_req = SafetyEvaluationRequest {
        tenant_id: &missing_tenant,
        asset_id: &a1,
        requester: &auth_actor_mt,
        action_id: "inventory-read",
        management_path: ManagementPath::Agent,
        intrusion: ActionIntrusion::PassiveObserve,
        target_selection: TargetSelection::NamedAsset,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: None,
        execution_gates: None,
    };
    assert!(matches!(
        store.evaluate_asset_safety(mt_req),
        Err(InventoryError::AssetNotFound(_))
    ));
    let ma_req = SafetyEvaluationRequest {
        tenant_id: &t1,
        asset_id: &missing_asset,
        requester: &auth_actor_t1,
        action_id: "inventory-read",
        management_path: ManagementPath::Agent,
        intrusion: ActionIntrusion::PassiveObserve,
        target_selection: TargetSelection::NamedAsset,
        assertions: &[],
        override_grant: None,
        redundancy_reservation: None,
        execution_gates: None,
    };
    assert!(matches!(
        store.evaluate_asset_safety(ma_req),
        Err(InventoryError::AssetNotFound(_))
    ));

    // OpenGraph export with hostname + empty tenant queries/groups
    let og_t1 = store.export_tenant_opengraph(&t1)?;
    assert!(og_t1.contains("h1.hospital.example"));
    let og_empty = store.export_tenant_opengraph(&missing_tenant)?;
    assert!(
        import_opengraph_json(&missing_tenant, &og_empty)?
            .nodes
            .is_empty()
    );

    let empty_q = SavedQuery {
        tenant_id: missing_tenant,
        query_id: "q-empty".to_owned(),
        name: "Empty".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
    };
    assert!(store.run_saved_query(&empty_q, 300)?.asset_ids.is_empty());
    let empty_grp = DynamicGroup {
        tenant_id: empty_grp_tenant,
        group_id: "grp-empty".to_owned(),
        name: "Empty".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
        purpose: GroupPurpose::Campaign,
    };
    assert!(
        store
            .evaluate_group(&empty_grp, &BTreeSet::new(), 300)?
            .members
            .is_empty()
    );

    // Reject Unicode bidi overrides/isolates and zero-width spoofers in printable fields
    for (cp, suffix) in [
        (0x202E_u32, "txt"),
        (0x2066_u32, "iso"),
        (0x200B_u32, "zwsp"),
        (0xFEFF_u32, "bom"),
        (0x00AD_u32, "shy"),
        (0x061C_u32, "alm"),
        (0x180E_u32, "mvs"),
        (0x2028_u32, "lsep"),
        (0xFFF9_u32, "ia"),
    ] {
        let Some(ch) = char::from_u32(cp) else {
            return Err("valid scalar value".into());
        };
        let spoofed = format!("safe{ch}{suffix}");
        assert!(matches!(
            crate::identity::validate_printable_bounded(&spoofed, "display_name"),
            Err(InventoryError::InvalidField {
                field: "display_name",
                ..
            })
        ));
    }
    assert!(
        crate::identity::validate_printable_bounded("ICU Pump #1 — Ward B", "display_name").is_ok()
    );
    Ok(())
}

#[test]
fn exact_boundary_and_mutation_guards() -> TestResult {
    let tenant = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let a1 = asset_id(1)?;
    let a2 = asset_id(2)?;
    let a3 = asset_id(3)?;

    // 1. graph.rs exact limits: Relationship::validate, OpenGraphNode::validate,
    //    export_opengraph_json, import_opengraph_json.
    let exact_evidence: BTreeSet<String> = (0..MAX_EVIDENCE_REFS_PER_EDGE)
        .map(|i| format!("ev-{i:03}"))
        .collect();
    let exact_rel = Relationship {
        tenant_id: tenant.clone(),
        edge_id: "edge-exact-ev".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a1.clone()),
        target: RelationshipEndpoint::Asset(a2.clone()),
        evidence_refs: exact_evidence,
        observed_at_unix: 1_700_000_000,
    };
    exact_rel.validate()?;

    let exact_kinds: BTreeSet<String> = (0..MAX_NODE_KINDS)
        .map(|i| format!("kind-{i:02}"))
        .collect();
    let exact_props: BTreeMap<String, String> = (0..MAX_NODE_PROPERTIES)
        .map(|i| (format!("prop-{i:02}"), format!("val-{i:02}")))
        .collect();
    let exact_node = OpenGraphNode {
        id: a1.as_str().to_owned(),
        kinds: exact_kinds,
        properties: exact_props,
    };
    exact_node.validate()?;

    // OpenGraph exact node ceiling & +2 overshoot for export and import.
    let exact_nodes: Vec<OpenGraphNode> = (0..MAX_GRAPH_NODES)
        .map(|i| OpenGraphNode {
            id: format!("node-{i:04}"),
            kinds: BTreeSet::from(["asset".to_owned()]),
            properties: BTreeMap::new(),
        })
        .collect();
    let exported_max_nodes = export_opengraph_json(&OpenGraphDocument {
        tenant_id: tenant.clone(),
        nodes: exact_nodes,
        edges: Vec::new(),
    })?;
    let imported_max_nodes = import_opengraph_json(&tenant, &exported_max_nodes)?;
    assert_eq!(imported_max_nodes.nodes.len(), MAX_GRAPH_NODES);

    let too_many_nodes_json = {
        let mut s = format!(
            "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[",
            tenant.as_str()
        );
        for i in 0..(MAX_GRAPH_NODES + 2) {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{}");
        }
        s.push_str("],\"edges\":[]}}");
        s
    };
    assert!(matches!(
        import_opengraph_json(&tenant, &too_many_nodes_json),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.nodes",
            ..
        })
    ));

    // OpenGraph exact edge ceiling & +2 overshoot for export and import.
    let exact_edges: Vec<Relationship> = (0..MAX_GRAPH_EDGES)
        .map(|i| Relationship {
            tenant_id: tenant.clone(),
            edge_id: format!("e-{i:05}"),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Service("src-1".to_owned()),
            target: RelationshipEndpoint::Service("dst-1".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: 100,
        })
        .collect();
    let exported_max_edges = export_opengraph_json(&OpenGraphDocument {
        tenant_id: tenant.clone(),
        nodes: vec![
            OpenGraphNode {
                id: "service:src-1".to_owned(),
                kinds: BTreeSet::from(["service".to_owned()]),
                properties: BTreeMap::new(),
            },
            OpenGraphNode {
                id: "service:dst-1".to_owned(),
                kinds: BTreeSet::from(["service".to_owned()]),
                properties: BTreeMap::new(),
            },
        ],
        edges: exact_edges,
    })?;
    let imported_max_edges = import_opengraph_json(&tenant, &exported_max_edges)?;
    assert_eq!(imported_max_edges.edges.len(), MAX_GRAPH_EDGES);

    let too_many_edges_json = {
        let mut s = format!(
            "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[],\"edges\":[",
            tenant.as_str()
        );
        for i in 0..(MAX_GRAPH_EDGES + 2) {
            if i > 0 {
                s.push(',');
            }
            s.push_str("{}");
        }
        s.push_str("]}}");
        s
    };
    assert!(matches!(
        import_opengraph_json(&tenant, &too_many_edges_json),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.edges",
            ..
        })
    ));

    // 2. QueryGovernorLimits exact ceilings, SavedQuery & DynamicGroup exact depth & scan limits.
    let exact_ceiling_limits = QueryGovernorLimits {
        max_nodes_scanned: MAX_QUERY_SCAN_CEILING,
        max_results: MAX_QUERY_RESULTS_CEILING,
        max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING,
        max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING,
        max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING,
    };
    exact_ceiling_limits.validate()?;

    let (_clock, mut store) = clocked_store(300);
    for (idx, aid) in [(1_u8, a1.clone()), (2_u8, a2.clone()), (3_u8, a3.clone())] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: aid,
            display_name: format!("Node {idx}"),
            hostname: None,
            aliases: vec![auth_alias(&format!("cert-q-{idx}"), 100, None)?],
            actor: actor.clone(),
            observed_at_unix: 200,
        })?;
    }
    let scan_limit_one = QueryGovernorLimits {
        max_nodes_scanned: 1,
        max_results: 10,
        max_predicate_depth: 1,
        max_predicate_nodes: 16,
        max_wall_clock_ms: 1_000,
    };
    let scan_limit_three = QueryGovernorLimits {
        max_nodes_scanned: 3,
        max_results: 10,
        max_predicate_depth: 1,
        max_predicate_nodes: 16,
        max_wall_clock_ms: 1_000,
    };
    let q_exact_depth_and_scan = SavedQuery {
        tenant_id: tenant.clone(),
        query_id: "q-exact".to_owned(),
        name: "Exact".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: scan_limit_three,
    };
    assert_eq!(
        store
            .run_saved_query(&q_exact_depth_and_scan, 500)?
            .scanned_count,
        3
    );
    // 3 views with limit 1 triggers scanned == 2 (which is > 1 and != 1, killing > -> ==).
    let q_over_scan = SavedQuery {
        limits: scan_limit_one,
        ..q_exact_depth_and_scan
    };
    assert!(matches!(
        store.run_saved_query(&q_over_scan, 500),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "nodes_scanned",
            ..
        })
    ));
    // Also test 2 views > limit 1 AND 3 views > limit 1 for DynamicGroup.
    let grp_exact = DynamicGroup {
        tenant_id: tenant.clone(),
        group_id: "grp-exact".to_owned(),
        name: "Exact Group".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: scan_limit_three,
        purpose: GroupPurpose::PassiveObservation,
    };
    assert_eq!(
        store
            .evaluate_group(&grp_exact, &BTreeSet::new(), 500)?
            .members
            .len(),
        3
    );
    let grp_over_scan = DynamicGroup {
        limits: scan_limit_one,
        ..grp_exact
    };
    assert!(matches!(
        store.evaluate_group(&grp_over_scan, &BTreeSet::new(), 500),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "nodes_scanned",
            ..
        })
    ));
    // Confirm > vs == on nodes_scanned with limit 1 and views.len() == 3 (scanned reaches 2 != 1,
    // and also test limit 2 with 4 views? No: loop breaks on scanned == limit + 1, so we need
    // scanned > limit to trigger at limit + 1, which fails if mutated to `== limit` only when
    // scanned never equals limit — wait: when scanned starts at 0 and increments by 1:
    // with views.len() == 1 and limit == 1, scanned == 1: `1 == 1` wrongly rejects!).
    // That's why we MUST also test views.len() == max_nodes_scanned (already tested above: 3 == 3)!

    // 3. identity.rs exact boundaries & has_active_authoritative_alias guards.
    let zero_len_valid_alias = raw_auth_alias("cert-zero-win", 500, Some(500));
    zero_len_valid_alias.validate()?;
    let mut fake_asset = store.get_asset(&tenant, &a1)?.ok_or("missing asset a1")?;
    // Replace aliases with (a) weak active alias and (b) verified authoritative expired alias
    // -> all must fail has_active_authoritative_alias.
    fake_asset.aliases = vec![
        weak_alias("mac", "aa:bb:cc:dd:ee:01")?,
        auth_alias("expired-auth", 100, Some(150))?,
    ];
    assert!(!fake_asset.has_active_authoritative_alias(200));

    let exact_256_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES);
    let over_258_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES + 2);
    crate::identity::validate_canonical_token(&exact_256_token, "tok")?;
    assert!(crate::identity::validate_canonical_token(&over_258_token, "tok").is_err());
    crate::identity::validate_entity_id(&exact_256_token, "ent")?;
    assert!(crate::identity::validate_entity_id("", "ent").is_err());
    assert!(crate::identity::validate_entity_id(&over_258_token, "ent").is_err());
    assert!(crate::identity::validate_entity_id("BAD_ENTITY", "ent").is_err());
    crate::identity::validate_printable_bounded(&exact_256_token, "prt")?;
    assert!(crate::identity::validate_printable_bounded(&over_258_token, "prt").is_err());

    // 4. repository.rs: InventoryDomainEventKind::as_str/Display, first_key selection with leading
    //    unmatched alias, merged_by_key exact/overshoot MAX_ALIASES_PER_ASSET, adjudicate_merge exact.
    let expected_event_kinds = [
        (InventoryDomainEventKind::AssetObserved, "asset.observed"),
        (
            InventoryDomainEventKind::AssetIdentityMerged,
            "asset.identity_merged",
        ),
        (
            InventoryDomainEventKind::AssetIdentitySplit,
            "asset.identity_split",
        ),
        (
            InventoryDomainEventKind::AssetQuarantined,
            "asset.quarantined",
        ),
        (
            InventoryDomainEventKind::AssetQuarantineCleared,
            "asset.quarantine_cleared",
        ),
        (
            InventoryDomainEventKind::SafetyProfileChanged,
            "safety_profile.changed",
        ),
        (
            InventoryDomainEventKind::InventoryChanged,
            "inventory.changed",
        ),
        (
            InventoryDomainEventKind::QueryResultAvailable,
            "query.result_available",
        ),
    ];
    for (kind, wire) in expected_event_kinds {
        assert_eq!(kind.as_str(), wire);
        assert_eq!(format!("{kind}"), wire);
    }

    // Conflicting authoritative aliases with a leading unmatched alias: first_key must be the
    // first MATCHING alias (`TenantWide(device-cert, cert-q-1)`), not the leading unmatched alias,
    // and not overwritten by `cert-q-2`.
    let conflict_outcome = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: tenant.clone(),
        proposed_asset_id: asset_id(99)?,
        display_name: "Conflict Probe".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("unmatched-leading-cert", 100, None)?,
            auth_alias("cert-q-1", 100, None)?,
            auth_alias("cert-q-2", 100, None)?,
        ],
        actor: actor.clone(),
        observed_at_unix: 250,
    })?;
    match conflict_outcome {
        CorrelationOutcome::QuarantinedAmbiguous {
            collision_key,
            reason,
            ..
        } => {
            assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
            assert_eq!(
                collision_key,
                AliasCollisionKey::TenantWide {
                    namespace: "device-cert".to_owned(),
                    value: "cert-q-1".to_owned(),
                }
            );
        }
        other => return Err(format!("expected QuarantinedAmbiguous, got {other:?}").into()),
    }

    // Exact MAX_ALIASES_PER_ASSET on merge into existing asset, then +2 overshoot.
    let a_cap = asset_id(10)?;
    let initial_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
        .map(|i| {
            if i == 0 {
                auth_alias("cert-cap-0", 100, None)
            } else {
                weak_alias("tag", &format!("cap-{i:02}"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: tenant.clone(),
        proposed_asset_id: a_cap.clone(),
        display_name: "Cap Host".to_owned(),
        hostname: None,
        aliases: initial_aliases,
        actor: actor.clone(),
        observed_at_unix: 300,
    })?;
    // Add 32 more distinct aliases (plus the shared auth alias) => total == 64 (MAX_ALIASES_PER_ASSET).
    let mut exact_fill_aliases = vec![auth_alias("cert-cap-0", 100, None)?];
    for i in 32..MAX_ALIASES_PER_ASSET {
        exact_fill_aliases.push(weak_alias("tag", &format!("cap-{i:02}"))?);
    }
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: asset_id(11)?,
            display_name: "Cap Host".to_owned(),
            hostname: None,
            aliases: exact_fill_aliases,
            actor: actor.clone(),
            observed_at_unix: 310,
        })?,
        CorrelationOutcome::MatchedExisting { .. }
    ));
    // Adding 2 more distinct aliases => total == 66 > 64 (kills > -> == and > -> >=).
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: asset_id(12)?,
            display_name: "Cap Host".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-cap-0", 100, None)?,
                weak_alias("tag", "cap-extra-1")?,
                weak_alias("tag", "cap-extra-2")?,
            ],
            actor: actor.clone(),
            observed_at_unix: 320,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "asset.aliases",
            ..
        })
    ));

    // adjudicate_merge carrying exact MAX_ALIASES_PER_ASSET succeeds.
    let m_surv = asset_id(13)?;
    let m_ret = asset_id(14)?;
    let surv_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
        .map(|i| {
            if i == 0 {
                auth_alias("cert-msurv-0", 100, None)
            } else {
                weak_alias("msurv", &format!("k-{i:02}"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ret_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
        .map(|i| {
            if i == 0 {
                auth_alias("cert-mret-0", 100, None)
            } else {
                weak_alias("mret", &format!("k-{i:02}"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: tenant.clone(),
        proposed_asset_id: m_surv.clone(),
        display_name: "Merge Survivor".to_owned(),
        hostname: None,
        aliases: surv_aliases,
        actor: actor.clone(),
        observed_at_unix: 330,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: tenant.clone(),
        proposed_asset_id: m_ret.clone(),
        display_name: "Merge Retired".to_owned(),
        hostname: None,
        aliases: ret_aliases,
        actor: actor.clone(),
        observed_at_unix: 330,
    })?;
    let merged = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: tenant.clone(),
        survivor_asset_id: m_surv,
        retired_asset_ids: BTreeSet::from([m_ret]),
        carry_aliases: true,
        actor: auth_requester_principal(&tenant, actor.clone())?,
        occurred_at_unix: 340,
        reason: "Exact alias capacity merge".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    assert_eq!(merged.aliases.len(), MAX_ALIASES_PER_ASSET);

    // 5. safety.rs exact ceilings & exact expiry boundaries.
    let mut exact_profile = sample_profile(
        tenant.clone(),
        a3.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    exact_profile.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS;
    exact_profile.permitted_intrusive_actions = (0..MAX_PROFILE_ACTIONS)
        .map(|i| format!("act-{i:03}"))
        .collect();
    exact_profile.vendor_excluded_actions = (0..MAX_PROFILE_ACTIONS)
        .map(|i| format!("excl-{i:03}"))
        .collect();
    exact_profile.required_additional_sources = (0..MAX_ADDITIONAL_SOURCES)
        .map(|i| (format!("src-{i:02}"), BTreeSet::from([actor.clone()])))
        .collect();
    exact_profile.validate()?;

    let exact_exp_assertion = verify_test_assertion(SafetyAssertion {
        tenant_id: tenant.clone(),
        asset_id: a3.clone(),
        property: SafetyProperty::ActiveUse,
        value: SafetyValue::Safe,
        issuer: actor.clone(),
        source_id: "ehr-feed".to_owned(),
        observed_at_unix: 1_000,
        expires_at_unix: 1_500,
    })?;
    assert!(exact_exp_assertion.is_fresh_for(&exact_profile, 1_499));
    assert!(!exact_exp_assertion.is_fresh_for(&exact_profile, 1_500));

    let req_principal = principal("requester@hospital.example")?;
    let auth_req_principal = auth_requester_principal(&tenant, req_principal.clone())?;
    let exact_exp_override = verify_test_override(SafetyOverride {
        tenant_id: tenant.clone(),
        asset_id: a3.clone(),
        override_id: next_override_ids().0,
        action_id: "act-000".to_owned(),
        management_path: ManagementPath::Agent,
        requester: req_principal,
        approver: actor,
        issued_at_unix: 1_000,
        expires_at_unix: 1_500,
        reason: "Approved window".to_owned(),
    })?;
    assert!(exact_exp_override.is_valid_for(
        &exact_profile,
        &auth_req_principal,
        "act-000",
        ManagementPath::Agent,
        &[],
        1_499
    ));
    assert!(!exact_exp_override.is_valid_for(
        &exact_profile,
        &auth_req_principal,
        "act-000",
        ManagementPath::Agent,
        &[],
        1_500
    ));

    // 6. snapshot.rs: SoftwareItem::validate error path, evaluate_freshness exact boundaries,
    //    MAX_SOFTWARE_ITEMS exact, MAX_EVIDENCE_SIGNATURE_B64_BYTES exact & +2,
    //    parse_rfc3339_utc_seconds & is_leap_year boundaries.
    let mut bad_sw = sample_software("openssl");
    bad_sw.publisher = String::new();
    let bad_sw_snap = sample_snapshot(
        tenant.clone(),
        a3.clone(),
        "snap-bad-sw",
        "2026-06-01T12:00:00Z",
        1_780_315_200,
        "linux",
        vec![bad_sw],
    )?;
    assert!(matches!(
        bad_sw_snap.validate(),
        Err(InventoryError::InvalidField {
            field: "software.publisher",
            ..
        })
    ));

    assert_eq!(
        evaluate_freshness(Some(2_000), Some(2_000), 2_000, 300),
        FreshnessState::Fresh
    );
    assert_eq!(
        evaluate_freshness(Some(2_000), Some(2_002), 2_000, 300),
        FreshnessState::Stale
    );
    assert_eq!(
        evaluate_freshness(Some(1_500), Some(1_000), 2_000, 600),
        FreshnessState::Stale
    );

    let exact_sw: Vec<SoftwareItem> = (0..MAX_SOFTWARE_ITEMS)
        .map(|i| sample_software(&format!("pkg-{i:04}")))
        .collect();
    let exact_sw_snap = sample_snapshot(
        tenant.clone(),
        a3.clone(),
        "snap-max-sw",
        "2026-06-01T12:00:00Z",
        1_780_315_200,
        "linux",
        exact_sw,
    )?;
    exact_sw_snap.validate()?;

    let exact_b64 = "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES);
    let exact_decoded = decode_standard(&exact_b64)?;
    let exact_sig = InventoryEvidenceSignature {
        signer: "key-1".to_owned(),
        algorithm: "ml-dsa-65".to_owned(),
        digest: sha256(&exact_decoded),
        value_b64: exact_b64,
    };
    exact_sig.validate()?;
    let over_sig = InventoryEvidenceSignature {
        value_b64: "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES + 4),
        ..exact_sig
    };
    assert!(over_sig.validate().is_err());

    // RFC 3339 single-delimiter corruptions, epoch 1970, pre-1970, hour/min/sec/day bounds, leap years.
    let valid_dates: &[(&str, u64)] = &[
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T23:59:59Z", 951_868_799),
        ("2024-02-29T12:34:56Z", 1_709_210_096),
    ];
    for (ts, secs) in valid_dates {
        let snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-ts-ok",
            ts,
            *secs,
            "linux",
            Vec::new(),
        )?;
        snap.validate()?;
    }
    let invalid_dates = [
        "2026-01-01T00:00:00Z0",
        "2026/01/01T00:00:00Z",
        "2026-01/01T00:00:00Z",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00-00:00Z",
        "2026-01-01T00:00-00Z",
        "2026-01-01T00:00:00+",
        "1969-12-31T23:59:59Z",
        "1968-01-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-32T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T25:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:61:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-01T00:00:61Z",
        "2100-02-29T00:00:00Z",
        "2023-02-29T00:00:00Z",
    ];
    for ts in invalid_dates {
        let snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-ts-bad",
            ts,
            0,
            "linux",
            Vec::new(),
        )?;
        assert!(
            matches!(
                snap.validate(),
                Err(InventoryError::InvalidField {
                    field: "snapshot.collected_at_rfc3339",
                    ..
                })
            ),
            "expected invalid RFC 3339 rejection for {ts}"
        );
    }

    Ok(())
}

#[test]
fn mutation_boundary_and_quarantine_edge_invariants() -> TestResult {
    let t = tenant_a()?;
    let actor = principal("auditor@hospital.example")?;
    let now = 1_797_080_000_u64;

    // 1. RelationshipEndpoint::node_kind and exact 256/257-byte wire id boundaries.
    let a_ep = asset_id(0x80)?;
    assert_eq!(RelationshipEndpoint::Asset(a_ep).node_kind(), "asset");
    assert_eq!(
        RelationshipEndpoint::Principal(actor.clone()).node_kind(),
        "principal"
    );
    assert_eq!(
        RelationshipEndpoint::Service("svc-a".to_owned()).node_kind(),
        "service"
    );
    assert_eq!(
        RelationshipEndpoint::Group("grp-a".to_owned()).node_kind(),
        "group"
    );
    let svc_256 = RelationshipEndpoint::Service("a".repeat(256 - "service:".len()));
    assert_eq!(svc_256.to_wire_id().len(), 256);
    assert_eq!(svc_256.validate("ep"), Ok(()));
    let svc_257 = RelationshipEndpoint::Service("a".repeat(257 - "service:".len()));
    assert_eq!(svc_257.to_wire_id().len(), 257);
    assert!(matches!(
        svc_257.validate("ep"),
        Err(InventoryError::InvalidField { field: "ep", .. })
    ));

    // 2. OpenGraphPageRequest::validate exact min/max bounds.
    let base_req = OpenGraphPageRequest {
        node_cursor: OpenGraphPageCursor::Start,
        edge_cursor: OpenGraphPageCursor::Start,
        max_nodes: 2,
        max_edges: 1,
    };
    assert_eq!(base_req.validate(), Ok(()));
    assert_eq!(
        OpenGraphPageRequest {
            max_nodes: MAX_GRAPH_NODES,
            max_edges: MAX_GRAPH_EDGES,
            ..base_req.clone()
        }
        .validate(),
        Ok(())
    );
    assert!(matches!(
        OpenGraphPageRequest {
            max_nodes: 1,
            ..base_req.clone()
        }
        .validate(),
        Err(InventoryError::InvalidField {
            field: "opengraph_page.max_nodes",
            ..
        })
    ));
    assert!(matches!(
        OpenGraphPageRequest {
            max_nodes: MAX_GRAPH_NODES + 1,
            ..base_req.clone()
        }
        .validate(),
        Err(InventoryError::InvalidField {
            field: "opengraph_page.max_nodes",
            ..
        })
    ));
    assert!(matches!(
        OpenGraphPageRequest {
            max_edges: 0,
            ..base_req.clone()
        }
        .validate(),
        Err(InventoryError::InvalidField {
            field: "opengraph_page.max_edges",
            ..
        })
    ));
    assert!(matches!(
        OpenGraphPageRequest {
            max_edges: MAX_GRAPH_EDGES + 1,
            ..base_req
        }
        .validate(),
        Err(InventoryError::InvalidField {
            field: "opengraph_page.max_edges",
            ..
        })
    ));

    // 3. DeviceSafetyProfile::validate exact issuer cap boundaries (== max ok, max + 1 err).
    let base_profile = sample_profile(
        t.clone(),
        asset_id(0x81)?,
        DeviceCriticality::ClinicalLifeCritical,
        actor.clone(),
    );
    let mut issuers_at_cap = BTreeSet::new();
    for idx in 0..MAX_AUTHORIZED_ASSERTION_ISSUERS {
        issuers_at_cap.insert(principal(&format!("issuer-{idx}@hospital.example"))?);
    }
    let mut issuers_over_cap = issuers_at_cap.clone();
    issuers_over_cap.insert(principal("issuer-overflow@hospital.example")?);

    let mut p_ok = base_profile.clone();
    p_ok.authorized_service_health_issuers = issuers_at_cap.clone();
    p_ok.authorized_redundancy_issuers = issuers_at_cap.clone();
    p_ok.required_additional_sources
        .insert("biomed-cap".to_owned(), issuers_at_cap);
    assert_eq!(p_ok.validate(), Ok(()));

    let mut p_bad_health = base_profile.clone();
    p_bad_health.authorized_service_health_issuers = issuers_over_cap.clone();
    assert!(matches!(
        p_bad_health.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.authorized_service_health_issuers",
            ..
        })
    ));

    let mut p_bad_red = base_profile.clone();
    p_bad_red.authorized_redundancy_issuers = issuers_over_cap.clone();
    assert!(matches!(
        p_bad_red.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.authorized_redundancy_issuers",
            ..
        })
    ));

    let mut p_bad_add = base_profile;
    p_bad_add
        .required_additional_sources
        .insert("biomed-over".to_owned(), issuers_over_cap);
    assert!(matches!(
        p_bad_add.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.required_additional_sources.issuers",
            ..
        })
    ));

    // 4. InventoryEvidenceSignature::validate rejects valid Base64 exceeding 8192 bytes.
    let over_b64 = "AAAA".repeat((crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES / 4) + 1);
    let over_decoded = decode_standard(&over_b64)?;
    let over_sig = InventoryEvidenceSignature {
        signer: "signer@hospital.example".to_owned(),
        algorithm: "ml-dsa-65".to_owned(),
        digest: sha256(&over_decoded),
        value_b64: over_b64,
    };
    assert!(matches!(
        over_sig.validate(),
        Err(InventoryError::InvalidField {
            field: "evidence_signature.value_b64",
            ..
        })
    ));

    // 5. Merge of already-quarantined survivor preserves original quarantine_reason without
    //    emitting duplicate AssetQuarantined events when no new collision occurs.
    let (_clock, mut store) = clocked_store(now + 200);
    let a_surv = asset_id(0x82)?;
    let a_peer1 = asset_id(0x83)?;
    let a_peer2 = asset_id(0x84)?;
    let a_ret1 = asset_id(0x85)?;
    let a_ret2 = asset_id(0x86)?;
    let a_other_live = asset_id(0x87)?;

    // Seed collision between a_surv and both a_peer1 & a_peer2 via a 3-way correlation.
    let shared_orig = auth_alias("cert-orig-collision", now - 50, None)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_surv.clone(),
        display_name: "Surv".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-surv-only", now - 50, None)?,
            shared_orig.clone(),
        ],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    // Register a_peer1 with an alias that activates at now+100 so initial registration succeeds,
    // then trigger collision at now+200 via a_peer2 sharing both a_surv and a_peer1 aliases.
    let p1_alias = auth_alias("cert-p1-only", now - 50, None)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_peer1.clone(),
        display_name: "Peer1".to_owned(),
        hostname: None,
        aliases: vec![p1_alias.clone()],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let p2_alias = auth_alias("cert-p2-only", now - 50, None)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_peer2.clone(),
        display_name: "Peer2".to_owned(),
        hostname: None,
        aliases: vec![p2_alias.clone()],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let q_out = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x88)?,
        display_name: "Trigger".to_owned(),
        hostname: None,
        aliases: vec![shared_orig, p1_alias, p2_alias],
        actor: actor.clone(),
        observed_at_unix: now + 10,
    })?;
    assert!(matches!(
        q_out,
        CorrelationOutcome::QuarantinedAmbiguous { .. }
    ));

    let orig_reason = store
        .get_asset(&t, &a_surv)?
        .ok_or("missing surv")?
        .quarantine_reason
        .ok_or("expected initial quarantine reason")?;

    // Retire a_peer2 (by merging into a_ret1? No, register a_ret1 and merge a_peer2 into a_surv
    // won't remove a_peer1!). First register a_ret1 (clean active asset) and merge a_ret1 into
    // already-quarantined a_surv while a_peer1 & a_peer2 are still live.
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_ret1.clone(),
        display_name: "Ret1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-ret1", now - 50, None)?],
        actor: actor.clone(),
        observed_at_unix: now + 20,
    })?;
    let board = principal("quarantine-board@hospital.example")?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now + 20,
    )?;
    let _ = store.drain_outbox(&t)?;
    let merged_same_adj = verify_merge_adjudication(
        &t,
        &a_surv,
        BTreeSet::from([a_ret1.clone()]),
        BTreeSet::from([a_surv.clone()]),
        BTreeSet::from([a_peer1.clone(), a_peer2.clone()]),
        actor.clone(),
        board.clone(),
        "approved merge of clean retired into quarantined survivor",
        store.trusted_now_unix(),
    )?;
    let merged_same = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_surv.clone(),
        retired_asset_ids: BTreeSet::from([a_ret1]),
        carry_aliases: true,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 30,
        reason: "merge clean retired into quarantined survivor".to_owned(),
        merge_adjudication: Some(merged_same_adj),
        safety_reconciliation: None,
    })?;
    assert_eq!(
        merged_same.lifecycle_state,
        AssetLifecycleState::Quarantined
    );
    assert_eq!(
        merged_same.quarantine_reason.as_deref(),
        Some(orig_reason.as_str())
    );
    let outbox_after_same = store.drain_outbox(&t)?;
    assert!(
        !outbox_after_same
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetQuarantined),
        "already-quarantined survivor with no new peers must not emit AssetQuarantined"
    );

    // Now retire a_peer2 via merge into a_surv while leaving a_peer1 live, then split a_surv:
    // live_quarantine_peers must include ONLY live a_peer1 and exclude retired a_peer2!
    let retire_peer2_adj = verify_merge_adjudication(
        &t,
        &a_surv,
        BTreeSet::from([a_peer2.clone()]),
        BTreeSet::from([a_surv.clone(), a_peer2.clone()]),
        BTreeSet::from([a_surv.clone(), a_peer1.clone(), a_peer2.clone()]),
        actor.clone(),
        board,
        "approved merge retiring peer2 into quarantined survivor",
        store.trusted_now_unix(),
    )?;
    let _ = store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a_surv.clone(),
        retired_asset_ids: BTreeSet::from([a_peer2.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 35,
        reason: "retire peer2 leaving peer1 live".to_owned(),
        merge_adjudication: Some(retire_peer2_adj),
        safety_reconciliation: None,
    })?;
    let a_split_q = asset_id(0x89)?;
    let split_q = store.adjudicate_split(SplitAdjudicationRequest {
        tenant_id: t.clone(),
        source_asset_id: a_surv.clone(),
        new_asset_id: a_split_q.clone(),
        new_display_name: "SplitFromQuarantined".to_owned(),
        new_hostname: None,
        moved_alias_keys: BTreeSet::from(
            [auth_alias("cert-ret1", now - 50, None)?.collision_key()],
        ),
        actor: actor.clone(),
        occurred_at_unix: now + 40,
        reason: "split quarantined source without collision".to_owned(),
    })?;
    assert_eq!(split_q.lifecycle_state, AssetLifecycleState::Quarantined);
    assert_eq!(
        split_q.quarantine_reason.as_deref(),
        Some(orig_reason.as_str())
    );
    let split_q_hist = store.identity_history(&t, &a_split_q)?;
    let q_entry = split_q_hist
        .iter()
        .find(|h| h.action == IdentityHistoryAction::Quarantined)
        .ok_or("expected quarantine history entry on split child")?;
    assert_eq!(q_entry.related_assets, BTreeSet::from([a_peer1]));

    // Registering another live asset with an overlapping authoritative alias window fails closed
    // at admission before any delayed collision can enter the store.
    let delayed_collision = auth_alias("cert-delayed-merge-hit", now + 100, None)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_ret2,
        display_name: "Ret2".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-ret2-active", now, None)?,
            delayed_collision,
        ],
        actor: actor.clone(),
        observed_at_unix: now + 45,
    })?;
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_other_live.clone(),
            display_name: "OtherLive".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-delayed-merge-hit", now + 40, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 45,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(store.get_asset(&t, &a_other_live)?.is_none());

    // 6. Split moving an EXPIRED authoritative alias colliding with another live asset stays
    //    Active, AND clear_quarantine succeeds when only an EXPIRED authoritative alias collides.
    let a_exp_src = asset_id(0x8a)?;
    let a_exp_live = asset_id(0x8b)?;
    let a_exp_child = asset_id(0x8c)?;
    let exp_alias = auth_alias("cert-expired-overlap", now - 100, Some(now - 10))?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_exp_src.clone(),
        display_name: "ExpSrc".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-exp-keep", now - 100, None)?,
            exp_alias.clone(),
        ],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_exp_live.clone(),
        display_name: "ExpLive".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-expired-overlap", now - 5, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let exp_child = store.adjudicate_split(SplitAdjudicationRequest {
        tenant_id: t.clone(),
        source_asset_id: a_exp_src.clone(),
        new_asset_id: a_exp_child.clone(),
        new_display_name: "ExpChild".to_owned(),
        new_hostname: None,
        moved_alias_keys: BTreeSet::from([exp_alias.collision_key()]),
        actor: actor.clone(),
        occurred_at_unix: now + 200,
        reason: "split expired alias".to_owned(),
    })?;
    assert_eq!(exp_child.lifecycle_state, AssetLifecycleState::Active);
    assert_eq!(exp_child.quarantine_reason, None);

    // Split a_split_q's own clean state? Better: clear_quarantine on a quarantined asset that
    // holds an expired alias overlapping a_exp_live succeeds at now + 250.
    let a_clr_q = asset_id(0x8d)?;
    let a_clr_peer = asset_id(0x8e)?;
    let clr_shared = auth_alias("cert-clr-exp", now, Some(now + 10))?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_clr_q.clone(),
        display_name: "ClrQ".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-clr-a", now, None)?, clr_shared.clone()],
        actor: actor.clone(),
        observed_at_unix: now + 1,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_clr_peer.clone(),
        display_name: "ClrPeer".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-clr-b", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now + 1,
    })?;
    let _ = store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x8f)?,
        display_name: "ClrTrig".to_owned(),
        hostname: None,
        aliases: vec![
            auth_alias("cert-clr-a", now, None)?,
            auth_alias("cert-clr-b", now, None)?,
        ],
        actor: actor.clone(),
        observed_at_unix: now + 2,
    })?;
    // Register live asset holding active cert-clr-exp after clr_shared expires at now+10.
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: asset_id(0x90)?,
        display_name: "ClrActiveHolder".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-clr-exp", now + 20, None)?],
        actor: actor.clone(),
        observed_at_unix: now + 25,
    })?;
    ensure_quarantine_clearance_board(
        &mut store,
        &t,
        &principal("quarantine-board@hospital.example")?,
        now + 29,
    )?;
    let cleared = clear_quarantine_adjudicated(
        &mut store,
        &t,
        &a_clr_q,
        actor.clone(),
        now + 30,
        "expired alias no longer collides",
        BTreeSet::from([a_clr_peer]),
    )?;
    assert_eq!(cleared.lifecycle_state, AssetLifecycleState::Active);

    // 7. Edge pagination deduplicates shared source node in page_nodes budget:
    //    2 edges sharing the same source span 3 nodes and MUST fit in max_nodes=3, max_edges=2.
    let (_og_clock, mut og_store) = clocked_store(now);
    og_store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_exp_src.clone(),
        display_name: "Hub".to_owned(),
        hostname: None,
        aliases: vec![auth_alias("cert-hub", now, None)?],
        actor,
        observed_at_unix: now,
    })?;
    og_store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-shared-src-1".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a_exp_src.clone()),
        target: RelationshipEndpoint::Service("svc-alpha".to_owned()),
        evidence_refs: BTreeSet::from(["ev-s1".to_owned()]),
        observed_at_unix: now,
    })?;
    og_store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-shared-src-2".to_owned(),
        kind: RelationshipKind::DependsOn,
        source: RelationshipEndpoint::Asset(a_exp_src),
        target: RelationshipEndpoint::Service("svc-beta".to_owned()),
        evidence_refs: BTreeSet::from(["ev-s2".to_owned()]),
        observed_at_unix: now,
    })?;
    let fit_page = og_store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Exhausted,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 3,
            max_edges: 2,
        },
    )?;
    assert_eq!(fit_page.edge_count, 2);
    assert_eq!(fit_page.node_count, 3);
    assert!(!fit_page.has_more);

    Ok(())
}

#[test]
fn trusted_clock_enforces_future_skew_across_mutations_and_ingests() -> TestResult {
    let now = 1_700_000_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let a1 = asset_id(0xE5)?;

    assert!(SystemTrustedClock.now_unix() > 0);
    assert_eq!(store.trusted_now_unix(), now);

    // Future-skewed asset registration is rejected
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "skew-asset".to_owned(),
            hostname: Some("skew-asset.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-skew-asset", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
        }),
        Err(InventoryError::InvalidField {
            field: "observation.observed_at_unix",
            ..
        })
    ));

    // Within skew succeeds
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "skew-asset".to_owned(),
        hostname: Some("skew-asset.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-skew-asset", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;

    // Future-skewed authority bootstrap rejected
    let skew_board = BTreeSet::from([board]);
    let skew_adj = verify_authority_adjudication(
        &store,
        &t,
        &skew_board,
        actor.clone(),
        platform_root_authority()?,
        "future skewed authority bootstrap",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: skew_board,
            actor: auth_requester_principal(&t, actor)?,
            occurred_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
            reason: "future skewed authority bootstrap".to_owned(),
            adjudication: skew_adj,
        }),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authorities.occurred_at_unix",
            ..
        })
    ));

    // Snapshot authenticated with future timestamp relative to store trusted clock fails closed
    let snap = sample_snapshot(
        t,
        a1,
        "snap-skew-store",
        "2023-11-14T22:18:25Z",
        now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 5,
        "linux",
        Vec::new(),
    )?;
    let auth = AcceptingSnapshotAuthenticator {
        expected_ref: "mtls-test-session",
    };
    let verified_ahead = AuthenticatedSnapshot::authenticate_at(
        snap,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-test-session".to_owned(),
        },
        &auth,
        now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 5,
    )?;
    assert!(matches!(
        store.ingest_snapshot(verified_ahead),
        Err(InventoryError::InvalidField {
            field: "snapshot.collected_at_unix",
            ..
        })
    ));
    Ok(())
}

#[test]
fn mutation_boundary_guards_for_adjudication_clock_merge_and_opengraph() -> TestResult {
    use munio_contracts::mcj1::{MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};

    // 1. Mcj1BudgetCost::fits_mcj1 enforces BOTH nodes and string_bytes limits
    assert!(
        crate::graph::Mcj1BudgetCost {
            nodes: MCJ1_MAX_NODES,
            string_bytes: MCJ1_MAX_STRING_BYTES,
        }
        .fits_mcj1()
    );
    assert!(
        !crate::graph::Mcj1BudgetCost {
            nodes: MCJ1_MAX_NODES + 1,
            string_bytes: 0,
        }
        .fits_mcj1()
    );
    assert!(
        !crate::graph::Mcj1BudgetCost {
            nodes: 0,
            string_bytes: MCJ1_MAX_STRING_BYTES + 1,
        }
        .fits_mcj1()
    );

    // 2. adjudication_window_valid exact expiry (<) and subtraction (not division) TTL check
    assert!(crate::safety::adjudication_window_valid(100, 200, 199));
    assert!(!crate::safety::adjudication_window_valid(100, 200, 200));
    assert!(!crate::safety::adjudication_window_valid(
        1_000_000,
        1_000_000 + MAX_ADJUDICATION_TTL_SECS + 1,
        1_000_000,
    ));

    let now = 1_700_000_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let owner = principal("owner@hospital.example")?;
    let a1 = asset_id(0xF1)?;
    let a2 = asset_id(0xF2)?;
    let a3 = asset_id(0xF3)?;

    // 3. Exact future-skew boundary (now + MAX_SNAPSHOT_CLOCK_SKEW_SECS) succeeds
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "skew-exact".to_owned(),
        hostname: Some("skew-exact.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-skew-exact", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS,
    })?;
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "skew-over".to_owned(),
            hostname: Some("skew-over.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-skew-over", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
        }),
        Err(InventoryError::InvalidField {
            field: "observation.observed_at_unix",
            ..
        })
    ));
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "merge-peer-1".to_owned(),
        hostname: Some("merge-peer-1.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-merge-peer-1", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a3.clone(),
        display_name: "merge-peer-2".to_owned(),
        hostname: Some("merge-peer-2.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-merge-peer-2", now, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;

    // 4. OpenGraph edge pagination reuses already-present dst_wire without double-counting
    let make_refs = |prefix: &str, count: usize| -> BTreeSet<String> {
        (0..count).map(|i| format!("{prefix}-{i}")).collect()
    };
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-shared-1".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a1.clone()),
        target: RelationshipEndpoint::Service("svc-shared".to_owned()),
        evidence_refs: make_refs("ev-a1", MAX_EVIDENCE_REFS_PER_EDGE - 10),
        observed_at_unix: now,
    })?;
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-shared-2".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a2.clone()),
        target: RelationshipEndpoint::Service("svc-shared".to_owned()),
        evidence_refs: make_refs("ev-a2", 10),
        observed_at_unix: now,
    })?;
    // Two edges touching 3 unique nodes (a1, a2, svc-shared) must both fit when max_nodes == 3
    let page = store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Exhausted,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 3,
            max_edges: 10,
        },
    )?;
    assert_eq!(page.edge_count, 2);
    assert_eq!(page.next_edge_cursor, OpenGraphPageCursor::Exhausted);

    // 5. Merge edge evidence coalesces up to exact MAX_EVIDENCE_REFS_PER_EDGE and preserves
    //    rewritten edges separately (no merge DoS, no evidence loss) when combined refs exceed cap
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "exact max evidence refs merge".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let rels_after_exact = store.list_relationships(&t)?;
    assert_eq!(rels_after_exact.len(), 1);
    assert_eq!(
        rels_after_exact[0].evidence_refs.len(),
        MAX_EVIDENCE_REFS_PER_EDGE
    );
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-shared-3".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a3.clone()),
        target: RelationshipEndpoint::Service("svc-shared".to_owned()),
        evidence_refs: make_refs("ev-a3", 2),
        observed_at_unix: now,
    })?;
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a3]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now,
        reason: "overflow evidence refs merge preserves separate edge".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;
    let rels_after_overflow = store.list_relationships(&t)?;
    assert_eq!(rels_after_overflow.len(), 2);
    assert!(rels_after_overflow.iter().all(|r| {
        r.source == RelationshipEndpoint::Asset(a1.clone())
            && r.target == RelationshipEndpoint::Service("svc-shared".to_owned())
            && r.evidence_refs.len() <= MAX_EVIDENCE_REFS_PER_EDGE
    }));

    // 6. SafetyProfileAdjudication exact MAX_ADJUDICATION_TTL_SECS boundary succeeds
    let profile_verifier = AcceptingSafetyProfileAdjudicationVerifier {
        expected_ref: "safety-adjudication-sig-",
    };
    let p = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
    let p_digest = p.canonical_digest()?;
    let _exact_profile_adj = VerifiedSafetyProfileAdjudication::verify(
        SafetyProfileAdjudication {
            tenant_id: t.clone(),
            asset_id: a1,
            approval_id: "adj-exact-ttl".to_owned(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: p_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
            justification: "exact ttl boundary".to_owned(),
        },
        "safety-adjudication-sig-exact-ttl",
        &profile_verifier,
    )?;

    // 7. TenantSafetyAuthorityAdjudication TTL zero, exact max, and over-max boundaries
    let auth_verifier = AcceptingTenantSafetyAuthorityAdjudicationVerifier {
        expected_prefix: "tenant-authority-sig-",
    };
    let auth_set = BTreeSet::from([board.clone()]);
    let auth_digest = canonical_safety_authorities_digest(&t, &auth_set)?;
    assert!(matches!(
        VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id: t.clone(),
                approval_id: "auth-zero-ttl".to_owned(),
                previous_authorities_revision: 0,
                previous_authorities_digest: auth_digest,
                proposed_authorities_digest: auth_digest,
                requested_by: actor.clone(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now,
                justification: "zero ttl".to_owned(),
            },
            "tenant-authority-sig-zero-ttl",
            &auth_verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authority_adjudication.expires_at_unix",
            ..
        })
    ));
    let _exact_auth_adj = VerifiedTenantSafetyAuthorityAdjudication::verify(
        TenantSafetyAuthorityAdjudication {
            tenant_id: t.clone(),
            approval_id: "auth-exact-ttl".to_owned(),
            previous_authorities_revision: 0,
            previous_authorities_digest: auth_digest,
            proposed_authorities_digest: auth_digest,
            requested_by: actor.clone(),
            approver: board.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
            justification: "exact max ttl".to_owned(),
        },
        "tenant-authority-sig-exact-ttl",
        &auth_verifier,
    )?;
    assert!(matches!(
        VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id: t,
                approval_id: "auth-over-ttl".to_owned(),
                previous_authorities_revision: 0,
                previous_authorities_digest: auth_digest,
                proposed_authorities_digest: auth_digest,
                requested_by: actor,
                approver: board,
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 2,
                justification: "over max ttl".to_owned(),
            },
            "tenant-authority-sig-over-ttl",
            &auth_verifier,
        ),
        Err(InventoryError::InvalidField {
            field: "tenant_safety_authority_adjudication.expires_at_unix",
            ..
        })
    ));
    Ok(())
}

#[test]
fn non_tofu_platform_bootstrap_and_atomic_tenant_provisioning() -> TestResult {
    let now = 1_700_007_000u64;
    let clock = Arc::new(FixedTrustedClock::new(now));
    let t = tenant_a()?;
    let t_atomic = tenant_b()?;
    let a1 = asset_id(0xC1)?;
    let actor = principal("provisioner@hospital.example")?;
    let board = principal("board@hospital.example")?;
    let root = platform_root_authority()?;

    // Store with NO configured platform bootstrap authorities fails closed (no TOFU)
    let mut unconfigured_store = InMemoryInventoryStore::with_clock(clock.clone());
    let bad_boot_adj = verify_authority_adjudication(
        &unconfigured_store,
        &t,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        root.clone(),
        "no platform bootstrap configured",
        now,
    )?;
    assert!(matches!(
        unconfigured_store.provision_tenant_with_safety_authorities(
            TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::from([board.clone()]),
                actor: auth_requester_principal(&t, actor.clone())?,
                occurred_at_unix: now,
                reason: "unconfigured platform root".to_owned(),
                adjudication: bad_boot_adj,
            }
        ),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    unconfigured_store.provision_tenant(&t)?;
    let bad_set_adj = verify_authority_adjudication(
        &unconfigured_store,
        &t,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        root.clone(),
        "no platform bootstrap configured on set",
        now,
    )?;
    assert!(matches!(
        unconfigured_store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::from([board.clone()]),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "unconfigured set".to_owned(),
            adjudication: bad_set_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Configured store rejects set_tenant_safety_authorities on an implicitly created tenant
    let (_clock2, mut store) = clocked_store(now);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1,
        display_name: "implicit-tenant-asset".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-implicit", now - 60, None)?],
        actor: actor.clone(),
        observed_at_unix: now,
    })?;
    let implicit_adj = verify_authority_adjudication(
        &store,
        &t,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        root.clone(),
        "implicit tenant rejected",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::from([board.clone()]),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "implicit tenant".to_owned(),
            adjudication: implicit_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Explicit provision_tenant unlocks bootstrap and emits a bootstrap-labeled outbox event
    let _ = store.drain_outbox(&t)?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone()]),
        actor.clone(),
        now,
    )?;
    assert_eq!(store.tenant_safety_authorities_revision(&t)?, 1);
    let boot_events = store.drain_outbox(&t)?;
    assert!(boot_events.iter().any(|ev| {
        ev.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged
            && ev.detail.contains("bootstrapped at rev 1")
    }));

    // Rotation emits an updated-labeled outbox event
    let board_alt = principal("board-alt@hospital.example")?;
    rotate_authorities(
        &mut store,
        &t,
        BTreeSet::from([board.clone(), board_alt.clone()]),
        actor.clone(),
        board.clone(),
        now,
    )?;
    let rot_events = store.drain_outbox(&t)?;
    assert!(rot_events.iter().any(|ev| {
        ev.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged
            && ev.detail.contains("updated to rev 2")
    }));

    // Post-bootstrap no-op rotation fails closed without advancing revision
    let noop_rot_adj = verify_authority_adjudication(
        &store,
        &t,
        &BTreeSet::from([board.clone(), board_alt]),
        actor.clone(),
        board.clone(),
        "noop authority rotation",
        now,
    )?;
    assert!(matches!(
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: BTreeSet::from([board.clone(), principal("board-alt@hospital.example")?,]),
            actor: auth_requester_principal(&t, actor.clone())?,
            occurred_at_unix: now,
            reason: "noop rotation".to_owned(),
            adjudication: noop_rot_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert_eq!(store.tenant_safety_authorities_revision(&t)?, 2);

    // Failed provision_tenant_with_safety_authorities is atomic (does NOT allocate tenant)
    let bad_atomic_adj = verify_authority_adjudication(
        &store,
        &t_atomic,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        board.clone(),
        "unauthorized bootstrapper",
        now,
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_atomic.clone(),
            authorities: BTreeSet::from([board.clone()]),
            actor: auth_requester_principal(&t_atomic, actor.clone())?,
            occurred_at_unix: now,
            reason: "unauthorized atomic provision".to_owned(),
            adjudication: bad_atomic_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert_eq!(store.tenant_safety_authorities_revision(&t_atomic)?, 0);
    // Tenant was not provisioned by the failed call, so valid atomic provision succeeds
    let ok_atomic_adj = verify_authority_adjudication(
        &store,
        &t_atomic,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        root.clone(),
        "valid atomic provision",
        now,
    )?;
    store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: t_atomic.clone(),
        authorities: BTreeSet::from([board.clone()]),
        actor: auth_requester_principal(&t_atomic, actor.clone())?,
        occurred_at_unix: now,
        reason: "valid atomic provision".to_owned(),
        adjudication: ok_atomic_adj,
    })?;
    assert_eq!(store.tenant_safety_authorities_revision(&t_atomic)?, 1);

    // Duplicate provision_tenant_with_safety_authorities fails closed
    let dup_atomic_adj = verify_authority_adjudication(
        &store,
        &t_atomic,
        &BTreeSet::from([board.clone()]),
        actor.clone(),
        root.clone(),
        "duplicate atomic provision",
        now,
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_atomic.clone(),
            authorities: BTreeSet::from([board]),
            actor: auth_requester_principal(&t_atomic, actor.clone())?,
            occurred_at_unix: now,
            reason: "duplicate atomic provision".to_owned(),
            adjudication: dup_atomic_adj,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));

    // Exact MAX_TENANT_SAFETY_AUTHORITIES succeeds on pre-existing rev-0 tenant, while > MAX fails closed
    let t_bounds = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
    store.provision_tenant(&t_bounds)?;
    let mut exact_max_set = BTreeSet::new();
    for idx in 0..MAX_TENANT_SAFETY_AUTHORITIES {
        exact_max_set.insert(principal(&format!("max-board-{idx:03}@hospital.example"))?);
    }
    let mut over_max_set = exact_max_set.clone();
    over_max_set.insert(principal("max-board-overflow@hospital.example")?);
    let over_adj = verify_authority_adjudication(
        &store,
        &t_bounds,
        &exact_max_set,
        actor.clone(),
        root.clone(),
        "over max authorities",
        now,
    )?;
    assert!(matches!(
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_bounds.clone(),
            authorities: over_max_set,
            actor: auth_requester_principal(&t_bounds, actor.clone())?,
            occurred_at_unix: now,
            reason: "over max".to_owned(),
            adjudication: over_adj,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "tenant.safety_authorities",
            ..
        })
    ));
    let exact_adj = verify_authority_adjudication(
        &store,
        &t_bounds,
        &exact_max_set,
        actor.clone(),
        root,
        "exact max authorities on existing rev 0 tenant",
        now,
    )?;
    store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: t_bounds.clone(),
        authorities: exact_max_set,
        actor: auth_requester_principal(&t_bounds, actor)?,
        occurred_at_unix: now,
        reason: "exact max".to_owned(),
        adjudication: exact_adj,
    })?;
    assert_eq!(store.tenant_safety_authorities_revision(&t_bounds)?, 1);
    Ok(())
}
