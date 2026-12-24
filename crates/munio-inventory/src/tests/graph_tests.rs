use super::*;

#[test]
fn opengraph_roundtrip_saved_queries_and_dynamic_group_campaign_exclusion() -> TestResult {
    let now = 1_797_069_650u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let a_std = asset_id(40)?;
    let a_clin = asset_id(41)?;
    let a_unk = asset_id(42)?;
    let owner = principal("owner@hospital.example")?;

    for (id, name, os, sw) in [
        (&a_std, "std-linux", "linux", "openssl"),
        (&a_clin, "clinical-mri", "linux", "openssl"),
        (&a_unk, "unclassified-box", "windows", "notepad"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: name.to_owned(),
            hostname: Some(format!("{name}.hospital.example")),
            aliases: vec![auth_alias(&format!("cert-{name}"), now - 1000, None)?],
            actor: auth_requester_principal(&t, owner.clone())?,
            observed_at_unix: now - 100,
        })?;
        let snap = sample_snapshot(
            t.clone(),
            id.clone(),
            &format!("snap-{name}"),
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            os,
            vec![sample_software(sw)],
        )?;
        store.ingest_snapshot(auth_snapshot(snap)?)?;
    }

    let safety_approver = principal("safety-approver@hospital.example")?;
    bootstrap_authorities(
        &mut store,
        &t,
        BTreeSet::from([safety_approver.clone()]),
        owner.clone(),
        now,
    )?;
    let req_std = profile_update_request(
        &store,
        sample_profile(
            t.clone(),
            a_std.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        ),
        owner.clone(),
        now,
        Some(safety_approver.clone()),
    )?;
    store.upsert_safety_profile(req_std)?;
    let req_clin = profile_update_request(
        &store,
        sample_profile(
            t.clone(),
            a_clin.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        ),
        owner.clone(),
        now,
        Some(safety_approver),
    )?;
    store.upsert_safety_profile(req_clin)?;
    // a_unk intentionally left without a profile (defaults to Unknown)

    // Add relationships across all RelationshipKind variants
    for (raw, kind) in [
        ("member_of", RelationshipKind::MemberOf),
        ("admin_to", RelationshipKind::AdminTo),
        ("has_session", RelationshipKind::HasSession),
        ("runs", RelationshipKind::Runs),
        ("depends_on", RelationshipKind::DependsOn),
        ("owns", RelationshipKind::Owns),
    ] {
        assert_eq!(RelationshipKind::parse(raw), Some(kind));
        assert_eq!(kind.to_string(), raw);
    }
    assert_eq!(RelationshipKind::parse("invalid"), None);

    let mut ev = BTreeSet::new();
    ev.insert("ev-001".to_owned());
    let edge = Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-01".to_owned(),
        kind: RelationshipKind::Owns,
        source: RelationshipEndpoint::Principal(owner.clone()),
        target: RelationshipEndpoint::Asset(a_clin.clone()),
        evidence_refs: ev.clone(),
        observed_at_unix: now,
    };
    store.add_relationship(edge.clone())?;
    assert!(matches!(
        store.add_relationship(edge.clone()),
        Err(InventoryError::DuplicateEntity {
            kind: "relationship",
            ..
        })
    ));
    assert_eq!(store.list_relationships(&t)?.len(), 1);

    // Self-loop and empty evidence rejected
    let mut bad_edge = edge.clone();
    bad_edge.edge_id = "edge-self".to_owned();
    bad_edge.target = bad_edge.source.clone();
    assert!(matches!(
        store.add_relationship(bad_edge),
        Err(InventoryError::InvalidField {
            field: "relationship.target",
            ..
        })
    ));
    let mut no_ev_edge = edge.clone();
    no_ev_edge.edge_id = "edge-noev".to_owned();
    no_ev_edge.evidence_refs.clear();
    assert!(matches!(
        store.add_relationship(no_ev_edge),
        Err(InventoryError::InvalidField {
            field: "relationship.evidence_refs",
            ..
        })
    ));
    let mut over_ev_edge = edge;
    over_ev_edge.edge_id = "edge-overev".to_owned();
    for i in 0..=MAX_EVIDENCE_REFS_PER_EDGE {
        over_ev_edge.evidence_refs.insert(format!("ev-{i}"));
    }
    assert!(matches!(
        store.add_relationship(over_ev_edge),
        Err(InventoryError::LimitExceeded {
            limit: "relationship.evidence_refs",
            ..
        })
    ));

    // OpenGraph deterministic export + strict import round-trip + tenant enforcement
    let exported = store.export_tenant_opengraph(&t)?;
    let imported = import_opengraph_json(&t, &exported)?;
    assert_eq!(imported.tenant_id, t);
    assert_eq!(imported.edges.len(), 1);
    assert_eq!(imported.nodes.len(), 4);
    let re_exported = export_opengraph_json(&imported)?;
    assert_eq!(exported, re_exported);
    assert_eq!(
        import_opengraph_json(&t_b, &exported),
        Err(InventoryError::TenantMismatch)
    );
    assert_eq!(
        import_opengraph_json(&TenantId::nil(), &exported),
        Err(InventoryError::NilTenant)
    );
    assert!(matches!(
        import_opengraph_json(&t, "not-json"),
        Err(InventoryError::GraphFormat(_))
    ));
    assert!(matches!(
        import_opengraph_json(&t, "[]"),
        Err(InventoryError::GraphFormat(_))
    ));

    // OpenGraph node/doc limit checks
    let mut bad_node = OpenGraphNode {
        id: "service:node-1".to_owned(),
        kinds: BTreeSet::new(),
        properties: BTreeMap::new(),
    };
    assert!(matches!(
        bad_node.validate(),
        Err(InventoryError::InvalidField {
            field: "opengraph.node.kinds",
            ..
        })
    ));
    for i in 0..=MAX_NODE_KINDS {
        bad_node.kinds.insert(format!("k-{i}"));
    }
    assert!(matches!(
        bad_node.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.node.kinds",
            ..
        })
    ));
    bad_node.kinds.clear();
    bad_node.kinds.insert("service".to_owned());
    for i in 0..=MAX_NODE_PROPERTIES {
        bad_node
            .properties
            .insert(format!("p-{i}"), "val".to_owned());
    }
    assert!(matches!(
        bad_node.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.node.properties",
            ..
        })
    ));

    let too_many_nodes = OpenGraphDocument {
        tenant_id: t.clone(),
        nodes: vec![
            OpenGraphNode {
                id: "service:n".to_owned(),
                kinds: BTreeSet::from(["service".to_owned()]),
                properties: BTreeMap::new(),
            };
            MAX_GRAPH_NODES + 1
        ],
        edges: vec![],
    };
    assert!(matches!(
        export_opengraph_json(&too_many_nodes),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.nodes",
            ..
        })
    ));
    let too_many_edges = OpenGraphDocument {
        tenant_id: t.clone(),
        nodes: vec![],
        edges: vec![
            Relationship {
                tenant_id: t.clone(),
                edge_id: "e".to_owned(),
                kind: RelationshipKind::Runs,
                source: RelationshipEndpoint::Service("svc-a".to_owned()),
                target: RelationshipEndpoint::Service("svc-b".to_owned()),
                evidence_refs: ev,
                observed_at_unix: now,
            };
            MAX_GRAPH_EDGES + 1
        ],
    };
    assert!(matches!(
        export_opengraph_json(&too_many_edges),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.edges",
            ..
        })
    ));

    // Saved query with compound predicates (And, Or, Not, Criticality, Lifecycle, OsFamily, Software, Relationship, Freshness)
    let query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-linux-openssl".to_owned(),
        name: "Fresh Linux hosts with OpenSSL".to_owned(),
        predicate: QueryPredicate::And(vec![
            QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            QueryPredicate::OsFamilyEquals("linux".to_owned()),
            QueryPredicate::SoftwareProductPresent("openssl".to_owned()),
            QueryPredicate::FreshnessEquals(FreshnessState::Fresh),
            QueryPredicate::Or(vec![
                QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
                QueryPredicate::HasRelationshipKind(RelationshipKind::Owns),
            ]),
            QueryPredicate::Not(Box::new(QueryPredicate::CriticalityEquals(
                DeviceCriticality::Unknown,
            ))),
        ]),
        limits: default_limits(),
    };
    let res = store.run_saved_query(&query, 300)?;
    assert_eq!(res.scanned_count, 3);
    assert!(!res.truncated);
    assert!(res.outbox_event_emitted);
    assert_eq!(res.asset_ids, vec![a_std.clone(), a_clin.clone()]);

    // Truncation check when max_results = 1
    let mut trunc_q = query.clone();
    trunc_q.limits.max_results = 1;
    let trunc_res = store.run_saved_query(&trunc_q, 300)?;
    assert!(trunc_res.truncated);
    assert_eq!(trunc_res.asset_ids.len(), 1);

    // Scan governor failure when max_nodes_scanned = 2 (< 3 assets)
    let mut scan_q = query.clone();
    scan_q.limits.max_nodes_scanned = 2;
    assert!(matches!(
        store.run_saved_query(&scan_q, 300),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "nodes_scanned",
            ..
        })
    ));

    // Predicate depth governor failure
    let mut depth_q = query.clone();
    depth_q.limits.max_predicate_depth = 2;
    assert!(matches!(
        store.run_saved_query(&depth_q, 300),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            ..
        })
    ));

    // Governor ceiling validation boundaries
    for bad_limits in [
        QueryGovernorLimits {
            max_nodes_scanned: 0,
            ..default_limits()
        },
        QueryGovernorLimits {
            max_nodes_scanned: MAX_QUERY_SCAN_CEILING + 1,
            ..default_limits()
        },
        QueryGovernorLimits {
            max_results: MAX_QUERY_RESULTS_CEILING + 1,
            ..default_limits()
        },
        QueryGovernorLimits {
            max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING + 1,
            ..default_limits()
        },
        QueryGovernorLimits {
            max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING + 1,
            ..default_limits()
        },
    ] {
        assert!(matches!(
            bad_limits.validate(),
            Err(InventoryError::InvalidField { .. })
        ));
    }

    // DynamicGroup campaign exclusion: Standard enters members; ClinicalLifeCritical & Unknown excluded
    let group = DynamicGroup {
        tenant_id: t.clone(),
        group_id: "grp-patch-ring".to_owned(),
        name: "Active fleet".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
        purpose: GroupPurpose::Campaign,
    };
    let mut prev = BTreeSet::new();
    prev.insert(a_unk.clone());
    let diff = store.evaluate_group(&group, &prev, 300)?;
    assert_eq!(diff.members, BTreeSet::from([a_std.clone()]));
    assert_eq!(diff.added, BTreeSet::from([a_std]));
    assert_eq!(diff.removed, BTreeSet::from([a_unk.clone()]));
    assert_eq!(diff.excluded_passive_only, BTreeSet::from([a_clin, a_unk]));
    assert!(!diff.truncated);

    // Outbox contains QueryResultAvailable
    let events = store.drain_outbox(&t)?;
    assert!(
        events
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::QueryResultAvailable)
    );
    Ok(())
}

#[test]
fn graph_strict_schema_predicate_nodes_top_k_and_wall_clock_governors() -> TestResult {
    let t = tenant_a()?;
    let t_b = tenant_b()?;
    let actor = principal("operator@hospital.example")?;
    let now = 1_797_073_000u64;

    // 1. OpenGraph rejects dangling edges, unknown keys, and duplicate kinds/evidence_refs
    let dangling_doc = OpenGraphDocument {
        tenant_id: t.clone(),
        nodes: vec![OpenGraphNode {
            id: "service:n-1".to_owned(),
            kinds: BTreeSet::from(["service".to_owned()]),
            properties: BTreeMap::new(),
        }],
        edges: vec![Relationship {
            tenant_id: t.clone(),
            edge_id: "e-dangling".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Service("n-1".to_owned()),
            target: RelationshipEndpoint::Service("n-missing".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        }],
    };
    assert!(matches!(
        export_opengraph_json(&dangling_doc),
        Err(InventoryError::GraphFormat(_))
    ));

    let ts = t.as_str();
    for strict_bad_json in [
        // Unknown top-level key
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","extra":1,"graph":{{"nodes":[],"edges":[]}}}}"#
        ),
        // Unknown graph key
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[],"edges":[],"extra":true}}}}"#
        ),
        // Unknown node key
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}},"extra":1}}],"edges":[]}}}}"#
        ),
        // Duplicate node kinds
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service","service"],"properties":{{}}}}],"edges":[]}}}}"#
        ),
        // Unknown edge key
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}},{{"id":"service:n2","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1"],"observed_at_unix":1,"extra":0}}]}}}}"#
        ),
        // Duplicate evidence_refs
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}},{{"id":"service:n2","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1","ev1"],"observed_at_unix":1}}]}}}}"#
        ),
        // Dangling edge on import
        format!(
            r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
        ),
    ] {
        assert!(
            import_opengraph_json(&t, &strict_bad_json).is_err(),
            "expected strict schema rejection for {strict_bad_json}"
        );
    }

    // 2. Iterative predicate node budget (width explosion) and deep nesting without stack overflow
    let wide_pred = QueryPredicate::And(vec![
        QueryPredicate::LifecycleEquals(
            AssetLifecycleState::Active
        );
        10
    ]);
    assert_eq!(wide_pred.node_count(), 11);
    assert_eq!(wide_pred.depth(), 2);
    let mut tight_limits = default_limits();
    tight_limits.max_predicate_nodes = 10;
    assert!(matches!(
        wide_pred.validate_bounds(&tight_limits),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            ..
        })
    ));
    tight_limits.max_predicate_nodes = 11;
    wide_pred.validate_bounds(&tight_limits)?;

    // Zero and over-ceiling max_predicate_nodes fail validation
    let zero_nodes = QueryGovernorLimits {
        max_predicate_nodes: 0,
        ..default_limits()
    };
    assert!(zero_nodes.validate().is_err());
    let over_nodes = QueryGovernorLimits {
        max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING + 1,
        ..default_limits()
    };
    assert!(over_nodes.validate().is_err());

    // Deeply nested predicate (depth 128) is evaluated iteratively without overflowing stack
    let mut deep_pred = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
    for _ in 0..128 {
        deep_pred = QueryPredicate::Not(Box::new(deep_pred));
    }
    assert_eq!(deep_pred.depth(), 129);
    assert_eq!(deep_pred.node_count(), 129);
    assert!(matches!(
        deep_pred.validate_bounds(&default_limits()),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            ..
        })
    ));

    // 3. AssetQueryView::new enforces tenant and asset_id consistency on profile & snapshot
    let (_clock, mut store) = clocked_store(now);
    let a1 = asset_id(0xE1)?;
    let a2 = asset_id(0xE2)?;
    let a3 = asset_id(0xE3)?;
    for (id, name) in [(&a1, "n1"), (&a2, "n2"), (&a3, "n3")] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id.clone(),
            display_name: name.to_owned(),
            hostname: None,
            aliases: vec![auth_alias(&format!("cert-{name}"), now, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?;
    }
    let rec1 = store.get_asset_view(&t, &a1)?.ok_or("missing a1")?;
    let rec2 = store.get_asset_view(&t, &a2)?.ok_or("missing a2")?;
    let rec3 = store.get_asset_view(&t, &a3)?.ok_or("missing a3")?;
    let prof_wrong_tenant = sample_profile(
        t_b.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let prof_wrong_asset = sample_profile(
        t.clone(),
        a2.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let snap_wrong_tenant = auth_snapshot(sample_snapshot(
        t_b,
        a1.clone(),
        "snap-wt",
        "2026-12-12T10:15:00Z",
        1_797_070_500,
        "linux",
        Vec::new(),
    )?)?;
    let snap_wrong_asset = auth_snapshot(sample_snapshot(
        t.clone(),
        a2.clone(),
        "snap-wa",
        "2026-12-12T10:15:00Z",
        1_797_070_500,
        "linux",
        Vec::new(),
    )?)?;
    let empty_rels = BTreeSet::new();
    assert!(matches!(
        AssetQueryView::new(&rec1, Some(&prof_wrong_tenant), None, &empty_rels),
        Err(InventoryError::TenantMismatch)
    ));
    assert!(matches!(
        AssetQueryView::new(&rec1, Some(&prof_wrong_asset), None, &empty_rels),
        Err(InventoryError::InvalidField {
            field: "query_view.safety_profile",
            ..
        })
    ));
    assert!(matches!(
        AssetQueryView::new(&rec1, None, Some(&snap_wrong_tenant), &empty_rels),
        Err(InventoryError::TenantMismatch)
    ));
    assert!(matches!(
        AssetQueryView::new(&rec1, None, Some(&snap_wrong_asset), &empty_rels),
        Err(InventoryError::InvalidField {
            field: "query_view.latest_snapshot",
            ..
        })
    ));

    // 4. Duplicate AssetId rejection & permutation-invariant top-K across saved query and dynamic group
    let prof1 = sample_profile(
        t.clone(),
        a1.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let prof2 = sample_profile(
        t.clone(),
        a2.clone(),
        DeviceCriticality::Standard,
        actor.clone(),
    );
    let prof3 = sample_profile(t.clone(), a3.clone(), DeviceCriticality::Standard, actor);
    // Exercise AssetQueryView accessors, GroupPurpose::as_str, and exact wall-clock budget boundary
    let snap1_valid = auth_snapshot(sample_snapshot(
        t.clone(),
        a1.clone(),
        "snap-v1",
        "2026-12-12T10:15:00Z",
        1_797_070_500,
        "linux",
        Vec::new(),
    )?)?;
    let v1_full = AssetQueryView::new(&rec1, Some(&prof1), Some(&snap1_valid), &empty_rels)?;
    assert_eq!(v1_full.asset().asset_id, a1);
    assert!(v1_full.safety_profile().is_some());
    assert_eq!(v1_full.latest_authenticated_snapshot(), Some(&snap1_valid));
    assert!(v1_full.latest_snapshot().is_some());
    assert!(v1_full.relationship_kinds().is_empty());
    assert_eq!(GroupPurpose::Campaign.as_str(), "campaign");
    assert_eq!(
        GroupPurpose::PassiveObservation.as_str(),
        "passive-observation"
    );
    // Exact max_authorized_override_approvers boundary succeeds; +1 fails
    let mut exact_approvers_prof = prof1.clone();
    for idx in 0..crate::MAX_AUTHORIZED_OVERRIDE_APPROVERS {
        exact_approvers_prof
            .authorized_override_approvers
            .insert(principal(&format!("approver{idx}@hospital.example"))?);
    }
    exact_approvers_prof.validate()?;
    exact_approvers_prof
        .authorized_override_approvers
        .insert(principal("approver-over@hospital.example")?);
    assert!(matches!(
        exact_approvers_prof.validate(),
        Err(InventoryError::LimitExceeded {
            limit: "safety_profile.authorized_override_approvers",
            ..
        })
    ));
    // Exact wall-clock boundary (elapsed == max_wall_clock_ms) succeeds
    let exact_clock_query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-clock-exact".to_owned(),
        name: "Exact Clock".to_owned(),
        predicate: QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
        limits: QueryGovernorLimits {
            max_results: 10,
            max_nodes_scanned: 10,
            max_predicate_depth: 2,
            max_predicate_nodes: 4,
            max_wall_clock_ms: 50,
        },
    };
    let exact_clock_res =
        evaluate_saved_query_with_clock(&exact_clock_query, &[v1_full], now, 3_600, || {
            Duration::from_millis(50)
        })?;
    assert_eq!(exact_clock_res.asset_ids, vec![a1.clone()]);

    let v1 = AssetQueryView::new(&rec1, Some(&prof1), None, &empty_rels)?;
    let v2 = AssetQueryView::new(&rec2, Some(&prof2), None, &empty_rels)?;
    let v3 = AssetQueryView::new(&rec3, Some(&prof3), None, &empty_rels)?;

    let q_top2 = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-top2".to_owned(),
        name: "Top 2".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: QueryGovernorLimits {
            max_results: 2,
            ..default_limits()
        },
    };
    assert!(matches!(
        evaluate_saved_query(&q_top2, &[v1, v1], now, 300),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));
    let res_fwd = evaluate_saved_query(&q_top2, &[v1, v2, v3], now, 300)?;
    let res_rev = evaluate_saved_query(&q_top2, &[v3, v2, v1], now, 300)?;
    assert_eq!(res_fwd.asset_ids, vec![a1.clone(), a2.clone()]);
    assert_eq!(res_fwd.asset_ids, res_rev.asset_ids);
    assert!(res_fwd.truncated && res_rev.truncated);

    // DynamicGroup default purpose is Campaign (safe-by-default) and permutation-invariant top-K
    assert_eq!(GroupPurpose::default(), GroupPurpose::Campaign);
    let grp_top2 = DynamicGroup {
        tenant_id: t,
        group_id: "grp-top2".to_owned(),
        name: "Top 2 Group".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: QueryGovernorLimits {
            max_results: 2,
            ..default_limits()
        },
        purpose: GroupPurpose::default(),
    };
    assert!(matches!(
        evaluate_dynamic_group(&grp_top2, &[v2, v2], &BTreeSet::new(), now, 300),
        Err(InventoryError::DuplicateEntity { kind: "asset", .. })
    ));
    let g_fwd = evaluate_dynamic_group(&grp_top2, &[v1, v2, v3], &BTreeSet::new(), now, 300)?;
    let g_rev = evaluate_dynamic_group(&grp_top2, &[v3, v2, v1], &BTreeSet::new(), now, 300)?;
    assert_eq!(g_fwd.members, BTreeSet::from([a1, a2]));
    assert_eq!(g_fwd.members, g_rev.members);
    assert!(g_fwd.truncated && g_rev.truncated);

    // 5. Deterministic wall-clock governor enforcement via evaluate_*_with_clock
    let expired_elapsed = || Duration::from_millis(q_top2.limits.max_wall_clock_ms + 1);
    assert!(matches!(
        evaluate_saved_query_with_clock(&q_top2, &[v1, v2], now, 300, expired_elapsed),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &grp_top2,
            &[v1, v2],
            &BTreeSet::new(),
            now,
            300,
            expired_elapsed
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));
    Ok(())
}

#[test]
fn paginated_opengraph_software_set_invariance_and_store_hardening() -> TestResult {
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let now = 1_797_076_000u64;
    let (_clock, mut store) = clocked_store(now);

    // 1. Snapshot software set uniqueness and permutation-invariant canonical digest
    let a_sw = asset_id(0x61)?;
    let dup_sw_err = sample_snapshot(
        t.clone(),
        a_sw.clone(),
        "snap-dup-sw",
        "2026-12-12T10:00:00Z",
        1_797_069_600,
        "linux",
        vec![sample_software("openssl"), sample_software("openssl")],
    )
    .err()
    .and_then(|err| err.downcast::<InventoryError>().ok());
    assert!(matches!(
        dup_sw_err.as_deref(),
        Some(InventoryError::DuplicateEntity {
            kind: "software",
            ..
        })
    ));
    let sw_ab = sample_snapshot(
        t.clone(),
        a_sw.clone(),
        "snap-perm",
        "2026-12-12T10:00:00Z",
        1_797_069_600,
        "linux",
        vec![sample_software("alpha"), sample_software("zeta")],
    )?;
    let sw_ba = sample_snapshot(
        t.clone(),
        a_sw.clone(),
        "snap-perm",
        "2026-12-12T10:00:00Z",
        1_797_069_600,
        "linux",
        vec![sample_software("zeta"), sample_software("alpha")],
    )?;
    assert_eq!(sw_ab.snapshot_digest, sw_ba.snapshot_digest);

    // 2. SnapshotAuthenticator rejection prevents forging AuthenticatedSnapshot
    assert_eq!(
        AuthenticatedSnapshot::authenticate_at(
            sw_ab,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "forged-ref".to_owned(),
            },
            &fail_closed_verifiers(),
            1_797_069_600,
        ),
        Err(InventoryError::UnauthenticatedIngest)
    );

    // 3. RelationshipEndpoint::Asset requires provisioned tenant and existing asset;
    //    non-asset edges also fail closed on unprovisioned tenant with TenantNotFound
    let missing_asset = asset_id(0x62)?;
    assert!(matches!(
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-unprovisioned".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(missing_asset.clone()),
            target: RelationshipEndpoint::Service("svc-a".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        }),
        Err(InventoryError::AssetNotFound(_))
    ));
    assert!(matches!(
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-unprovisioned-non-asset".to_owned(),
            kind: RelationshipKind::Owns,
            source: RelationshipEndpoint::Principal(principal("ops-rel@hospital.example")?),
            target: RelationshipEndpoint::Service("svc-a".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        }),
        Err(InventoryError::TenantNotFound(_))
    ));
    store.provision_tenant(&t)?;
    assert!(matches!(
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-unresolved".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(missing_asset),
            target: RelationshipEndpoint::Service("svc-a".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        }),
        Err(InventoryError::AssetNotFound(_))
    ));

    // 4. Paginated OpenGraph export scales past MAX_GRAPH_NODES (2,050 assets + edges)
    //    while single-shot export fails closed with LimitExceeded.
    let total_assets = MAX_GRAPH_NODES + 2;
    let mut first_id: Option<AssetId> = None;
    let mut second_id: Option<AssetId> = None;
    for idx in 0..total_assets {
        let id = AssetId::parse(&format!("00000000-0000-4000-8000-{idx:012x}"))?;
        if idx == 0 {
            first_id = Some(id.clone());
        } else if idx == 1 {
            second_id = Some(id.clone());
        }
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: id,
            display_name: format!("Host-{idx:04}"),
            hostname: None,
            aliases: vec![auth_alias(&format!("cert-scale-{idx:04}"), now - 10, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?;
    }
    let Some(first_id) = first_id else {
        return Err("missing first_id".into());
    };
    let Some(second_id) = second_id else {
        return Err("missing second_id".into());
    };
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-scale-1".to_owned(),
        kind: RelationshipKind::DependsOn,
        source: RelationshipEndpoint::Asset(first_id),
        target: RelationshipEndpoint::Asset(second_id),
        evidence_refs: BTreeSet::from(["ev-scale".to_owned()]),
        observed_at_unix: now,
    })?;
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-scale-2".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Service("web".to_owned()),
        target: RelationshipEndpoint::Group("clinical".to_owned()),
        evidence_refs: BTreeSet::from(["ev-scale-2".to_owned()]),
        observed_at_unix: now,
    })?;

    // Single-shot export fails closed above MAX_GRAPH_NODES
    assert!(matches!(
        store.export_tenant_opengraph(&t),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.nodes",
            ..
        })
    ));

    // Paginated export covers all nodes and edges in valid self-contained OpenGraph pages
    let mut node_cursor = OpenGraphPageCursor::Start;
    let mut edge_cursor = OpenGraphPageCursor::Start;
    let mut seen_nodes = BTreeSet::new();
    let mut seen_edges = BTreeSet::new();
    let mut page_count = 0usize;
    loop {
        let page = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: node_cursor.clone(),
                edge_cursor: edge_cursor.clone(),
                max_nodes: 1_000,
                max_edges: 1,
            },
        )?;
        page_count += 1;
        assert!(page_count <= 32, "pagination must terminate");
        let parsed = import_opengraph_json(&t, &page.json)?;
        assert_eq!(parsed.nodes.len(), page.node_count);
        assert_eq!(parsed.edges.len(), page.edge_count);
        for n in parsed.nodes {
            seen_nodes.insert(n.id);
        }
        for e in parsed.edges {
            seen_edges.insert(e.edge_id);
        }
        node_cursor = page.next_node_cursor;
        edge_cursor = page.next_edge_cursor;
        if !page.has_more {
            break;
        }
    }
    assert!(page_count >= 4);
    assert_eq!(seen_nodes.len(), total_assets + 2);
    assert_eq!(seen_edges.len(), 2);

    // 5. run_saved_query on an unknown tenant does NOT allocate a tenant entry and sets outbox_event_emitted = false
    let unknown_t = TenantId::parse("99999999-9999-4999-8999-999999999999")?;
    let empty_q = SavedQuery {
        tenant_id: unknown_t.clone(),
        query_id: "q-no-alloc".to_owned(),
        name: "No Alloc".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: default_limits(),
    };
    let empty_res = store.run_saved_query(&empty_q, 300)?;
    assert!(!empty_res.outbox_event_emitted);
    assert!(store.drain_outbox(&unknown_t)?.is_empty());

    // 6. MAX_TENANTS enforcement prevents unbounded tenant map allocation
    let (_multi_clock, mut multi_store) = clocked_store(now);
    for idx in 0..MAX_TENANTS {
        let tid = TenantId::parse(&format!("10000000-0000-4000-8000-{idx:012x}"))?;
        let aid = AssetId::parse(&format!("20000000-0000-4000-8000-{idx:012x}"))?;
        let alias = auth_alias_for(&tid, "c", now, None)?;
        multi_store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tid.clone(),
            proposed_asset_id: aid,
            display_name: "T".to_owned(),
            hostname: None,
            aliases: vec![alias],
            actor: auth_requester_principal(&tid, actor.clone())?,
            observed_at_unix: now,
        })?;
    }
    let over_tid = TenantId::parse("10000000-0000-4000-8000-ffffffffffff")?;
    let over_aid = AssetId::parse("20000000-0000-4000-8000-ffffffffffff")?;
    let over_alias = auth_alias_for(&over_tid, "c", now, None)?;
    assert!(matches!(
        multi_store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: over_tid.clone(),
            proposed_asset_id: over_aid,
            display_name: "Over".to_owned(),
            hostname: None,
            aliases: vec![over_alias],
            actor: auth_requester_principal(&over_tid, actor)?,
            observed_at_unix: now,
        }),
        Err(InventoryError::LimitExceeded {
            limit: "store.tenants",
            ..
        })
    ));
    Ok(())
}

#[test]
fn opengraph_page_edge_cases_split_live_peer_quarantine_and_source_rel_queries() -> TestResult {
    let t = tenant_a()?;
    let unknown_t = tenant_b()?;
    let actor = principal("admin-cov@hospital.example")?;
    let now = 1_797_070_000_u64;
    let (_clock, mut store) = clocked_store(now + 2_000);

    // 1. Unknown tenant paginated export returns empty exhausted page.
    let unknown_page = store.export_tenant_opengraph_page(
        &unknown_t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Start,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 10,
            max_edges: 10,
        },
    )?;
    assert_eq!(unknown_page.node_count, 0);
    assert_eq!(unknown_page.edge_count, 0);
    assert_eq!(
        unknown_page.next_node_cursor,
        OpenGraphPageCursor::Exhausted
    );
    assert_eq!(
        unknown_page.next_edge_cursor,
        OpenGraphPageCursor::Exhausted
    );
    assert!(!unknown_page.has_more);

    // 2. Asset-only tenant (no relationships) transitions directly to exhausted edge cursor,
    //    and calling again with both cursors exhausted returns an empty page.
    let a_src = asset_id(0x73)?;
    let a_peer = asset_id(0x74)?;
    let a_split = asset_id(0x75)?;
    let delayed_shared = auth_alias("cert-split-overlap", now + 1_000, Some(now + 5_000))?;
    let keep_alias = auth_alias("cert-src-keep", now - 10, None)?;
    let peer_shared = auth_alias("cert-split-overlap", now - 10, Some(now + 5_000))?;

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a_src.clone(),
        display_name: "Source-Asset".to_owned(),
        hostname: Some("src.example".to_owned()),
        aliases: vec![keep_alias, delayed_shared.clone()],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let no_rel_page = store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Start,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 10,
            max_edges: 10,
        },
    )?;
    assert_eq!(no_rel_page.node_count, 1);
    assert_eq!(no_rel_page.edge_count, 0);
    assert_eq!(no_rel_page.next_node_cursor, OpenGraphPageCursor::Exhausted);
    assert_eq!(no_rel_page.next_edge_cursor, OpenGraphPageCursor::Exhausted);
    assert!(!no_rel_page.has_more);

    let exhausted_page = store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Exhausted,
            edge_cursor: OpenGraphPageCursor::Exhausted,
            max_nodes: 10,
            max_edges: 10,
        },
    )?;
    assert_eq!(exhausted_page.node_count, 0);
    assert_eq!(exhausted_page.edge_count, 0);
    assert!(!exhausted_page.has_more);

    // 3. Registering a live peer with an overlapping authoritative alias window fails closed
    //    at admission, and splitting an Active asset with a non-overlapping alias keeps both Active.
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_peer.clone(),
            display_name: "Peer-Asset".to_owned(),
            hostname: None,
            aliases: vec![peer_shared],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    assert!(store.get_asset(&t, &a_peer)?.is_none());
    let split_asset = store.adjudicate_split(SplitAdjudicationRequest {
        tenant_id: t.clone(),
        source_asset_id: a_src.clone(),
        new_asset_id: a_split,
        new_display_name: "Split-Child".to_owned(),
        new_hostname: None,
        moved_alias_keys: BTreeSet::from([delayed_shared.collision_key()]),
        actor: auth_requester_principal(&t, actor)?,
        occurred_at_unix: now + 2_000,
        reason: "split clean alias".to_owned(),
    })?;
    assert_eq!(split_asset.lifecycle_state, AssetLifecycleState::Active);

    // 4. Add two edges spanning 3 distinct nodes; edge-page export with max_nodes=2 stops on
    //    the second edge due to the node budget and resumes cleanly on the next page.
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-cov-1".to_owned(),
        kind: RelationshipKind::Runs,
        source: RelationshipEndpoint::Asset(a_src.clone()),
        target: RelationshipEndpoint::Service("svc-one".to_owned()),
        evidence_refs: BTreeSet::from(["ev-cov-1".to_owned()]),
        observed_at_unix: now + 2_000,
    })?;
    store.add_relationship(Relationship {
        tenant_id: t.clone(),
        edge_id: "edge-cov-2".to_owned(),
        kind: RelationshipKind::DependsOn,
        source: RelationshipEndpoint::Asset(a_src.clone()),
        target: RelationshipEndpoint::Service("svc-two".to_owned()),
        evidence_refs: BTreeSet::from(["ev-cov-2".to_owned()]),
        observed_at_unix: now + 2_000,
    })?;
    let edge_page_1 = store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Exhausted,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 2,
            max_edges: 10,
        },
    )?;
    assert_eq!(edge_page_1.edge_count, 1);
    assert_eq!(edge_page_1.node_count, 2);
    assert!(edge_page_1.has_more);
    let edge_page_2 = store.export_tenant_opengraph_page(
        &t,
        &OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Exhausted,
            edge_cursor: edge_page_1.next_edge_cursor,
            max_nodes: 2,
            max_edges: 10,
        },
    )?;
    assert_eq!(edge_page_2.edge_count, 1);
    assert!(!edge_page_2.has_more);

    // 5. Saved query & dynamic group matching incident relationship kind where asset is source.
    let rel_query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-src-rel".to_owned(),
        name: "Source Runs".to_owned(),
        predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
        limits: default_limits(),
    };
    let q_res = store.run_saved_query(&rel_query, 300)?;
    assert_eq!(q_res.asset_ids, vec![a_src.clone()]);

    let rel_group = DynamicGroup {
        tenant_id: t,
        group_id: "g-src-rel".to_owned(),
        name: "Source Runs Group".to_owned(),
        predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
        limits: default_limits(),
        purpose: GroupPurpose::PassiveObservation,
    };
    let g_diff = store.evaluate_group(&rel_group, &BTreeSet::new(), 300)?;
    assert_eq!(g_diff.members, BTreeSet::from([a_src]));
    Ok(())
}

#[test]
fn public_controlled_clock_evaluators_enforce_deterministic_wall_clock_budgets() -> TestResult {
    let t = tenant_a()?;
    let a1 = asset_id(0xE9)?;
    let actor = principal("collector@hospital.example")?;
    let now = 1_797_070_000u64;
    let (_clock, mut store) = clocked_store(now);

    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "Clocked Host".to_owned(),
        hostname: Some("clocked.hospital.example".to_owned()),
        aliases: vec![auth_alias("cert-clocked", now - 10, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now,
    })?;
    let _ = store.drain_outbox(&t)?;

    let query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-clocked".to_owned(),
        name: "Clocked Query".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: QueryGovernorLimits {
            max_predicate_depth: 4,
            max_predicate_nodes: 8,
            max_nodes_scanned: 10,
            max_results: 10,
            max_wall_clock_ms: 50,
        },
    };
    let group = DynamicGroup {
        tenant_id: t.clone(),
        group_id: "g-clocked".to_owned(),
        name: "Clocked Group".to_owned(),
        predicate: query.predicate.clone(),
        limits: query.limits,
        purpose: GroupPurpose::PassiveObservation,
    };

    // Store-level controlled-clock query & group evaluation succeed within budget
    let q_res = store.run_saved_query_with_clock(&query, 300, || Duration::from_millis(5))?;
    assert_eq!(q_res.asset_ids, vec![a1.clone()]);
    assert!(q_res.outbox_event_emitted);

    let g_diff = store
        .evaluate_group_with_clock(&group, &BTreeSet::new(), 300, || Duration::from_millis(5))?;
    assert_eq!(g_diff.members, BTreeSet::from([a1.clone()]));

    // Store-level controlled-clock query & group fail closed when wall_clock_ms is exceeded
    assert!(matches!(
        store.run_saved_query_with_clock(&query, 300, || Duration::from_millis(51)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));
    assert!(matches!(
        store.evaluate_group_with_clock(&group, &BTreeSet::new(), 300, || {
            Duration::from_millis(51)
        }),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));

    // Direct crate-root re-exports also enforce deterministic clock budgets
    let asset_rec = store.get_asset_view(&t, &a1)?.ok_or("missing a1")?;
    let rels = BTreeSet::new();
    let view = AssetQueryView::new(&asset_rec, None, None, &rels)?;
    let direct_q =
        evaluate_saved_query_with_clock(&query, &[view], now, 300, || Duration::from_millis(10))?;
    assert_eq!(direct_q.asset_ids, vec![a1.clone()]);
    let direct_g =
        evaluate_dynamic_group_with_clock(&group, &[view], &BTreeSet::new(), now, 300, || {
            Duration::from_millis(10)
        })?;
    assert_eq!(direct_g.members, BTreeSet::from([a1]));
    Ok(())
}

#[test]
fn query_outbox_isolation_incremental_rel_index_and_merge_edge_rewrite() -> TestResult {
    let now = 1_700_083_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let a1 = asset_id(0xE6)?;
    let a2 = asset_id(0xE7)?;
    let a3 = asset_id(0xE8)?;

    for (aid, name) in [
        (a1.clone(), "rel-a1.hospital.example"),
        (a2.clone(), "rel-a2.hospital.example"),
        (a3.clone(), "rel-a3.hospital.example"),
    ] {
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: aid,
            display_name: name.to_owned(),
            hostname: Some(name.to_owned()),
            aliases: vec![auth_alias_for(&t, name, now - 60, None)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now,
        })?;
    }
    let _ = store.drain_outbox(&t)?;

    // Edge between a2 -> a1 (will become a1 -> a1 self-loop on merge and be dropped)
    // Edge between a2 -> a3 (will rewrite to a1 -> a3 on merge)
    // Edge between a1 -> a3 of same kind (will dedup with rewritten a2 -> a3)
    // Distinct edge a2 -> a3 of Runs (will survive on a1 and update incremental index)
    let make_edge = |id: &str, src: AssetId, dst: AssetId, kind: RelationshipKind| Relationship {
        tenant_id: t.clone(),
        edge_id: id.to_owned(),
        kind,
        source: RelationshipEndpoint::Asset(src),
        target: RelationshipEndpoint::Asset(dst),
        evidence_refs: BTreeSet::from(["ev-rel".to_owned()]),
        observed_at_unix: now,
    };
    store.add_relationship(make_edge(
        "edge-selfloop",
        a2.clone(),
        a1.clone(),
        RelationshipKind::DependsOn,
    ))?;
    store.add_relationship(make_edge(
        "edge-dup-a",
        a1.clone(),
        a3.clone(),
        RelationshipKind::DependsOn,
    ))?;
    store.add_relationship(make_edge(
        "edge-dup-b",
        a2.clone(),
        a3.clone(),
        RelationshipKind::DependsOn,
    ))?;
    store.add_relationship(make_edge(
        "edge-runs",
        a2.clone(),
        a3.clone(),
        RelationshipKind::Runs,
    ))?;

    let std_limits = QueryGovernorLimits {
        max_nodes_scanned: 100,
        max_results: 100,
        max_predicate_depth: 8,
        max_predicate_nodes: 32,
        max_wall_clock_ms: 5_000,
    };
    let query_runs = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-runs".to_owned(),
        name: "assets participating in runs edges".to_owned(),
        predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
        limits: std_limits,
    };
    let before_merge = store.run_saved_query(&query_runs, 3_600)?;
    assert_eq!(before_merge.asset_ids, vec![a2.clone(), a3.clone()]);

    // Merge a2 into survivor a1: edges rewrite atomically, self-loop drops, duplicate dedups
    store.adjudicate_merge(MergeAdjudicationRequest {
        tenant_id: t.clone(),
        survivor_asset_id: a1.clone(),
        retired_asset_ids: BTreeSet::from([a2.clone()]),
        carry_aliases: false,
        actor: auth_requester_principal(&t, actor.clone())?,
        occurred_at_unix: now + 5,
        reason: "merge with edge rewrite".to_owned(),
        merge_adjudication: None,
        safety_reconciliation: None,
    })?;

    let rels_after = store.list_relationships(&t)?;
    assert_eq!(rels_after.len(), 2);
    assert!(rels_after.iter().all(|r| r.source != r.target));

    let after_merge = store.run_saved_query(&query_runs, 3_600)?;
    assert_eq!(after_merge.asset_ids, vec![a1, a3.clone()]);

    // Retired endpoint is rejected on new add_relationship
    assert!(matches!(
        store.add_relationship(make_edge(
            "edge-retired-endpoint",
            a2,
            a3,
            RelationshipKind::DependsOn,
        )),
        Err(InventoryError::AssetInactive(_))
    ));

    // Exhausting query_outbox sets outbox_event_emitted == false without starving mutations
    let _ = store.drain_outbox(&t)?;
    for _ in 0..MAX_QUERY_OUTBOX_EVENTS_PER_TENANT {
        let res = store.run_saved_query(&query_runs, 3_600)?;
        assert!(res.outbox_event_emitted);
    }
    let saturated = store.run_saved_query(&query_runs, 3_600)?;
    assert!(!saturated.outbox_event_emitted);

    // Mutation still succeeds and emits into the primary mutation outbox
    let a4 = asset_id(0xE9)?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a4,
        display_name: "unstarved".to_owned(),
        hostname: Some("unstarved.hospital.example".to_owned()),
        aliases: vec![auth_alias_for(&t, "ek-unstarved", now, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now + 10,
    })?;
    let drained = store.drain_outbox(&t)?;
    assert!(
        drained
            .iter()
            .any(|e| e.kind == InventoryDomainEventKind::AssetObserved)
    );
    Ok(())
}

#[test]
fn zero_match_wall_clock_budget_and_long_snapshot_evidence_id_and_alias_overlap() -> TestResult {
    let now = 1_700_000_000u64;
    let (clock, mut store) = clocked_store(now - 200);
    let t = tenant_a()?;
    let actor = principal("operator@hospital.example")?;
    let a1 = asset_id(0xEA)?;
    let a2 = asset_id(0xEB)?;

    // 1. Overlapping authoritative alias windows rejected; strictly disjoint windows accepted
    let make_windowed_alias =
        |from: u64, until: u64| -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
            auth_alias_for(&t, "ek-window-shared", from, Some(until))
        };
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "win-1".to_owned(),
        hostname: Some("win-1.hospital.example".to_owned()),
        aliases: vec![make_windowed_alias(now - 500, now - 100)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now - 200,
    })?;
    // Observed after a1's alias window [now - 500, now - 100) expired so it cannot correlate
    // to a1, yet its own window [now - 200, now) overlaps a1's historical claim and fails closed.
    clock.set(now - 50);
    assert!(matches!(
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "win-2".to_owned(),
            hostname: Some("win-2.hospital.example".to_owned()),
            aliases: vec![make_windowed_alias(now - 200, now)?],
            actor: auth_requester_principal(&t, actor.clone())?,
            observed_at_unix: now - 50,
        }),
        Err(InventoryError::AdjudicationConflict(_))
    ));
    // Adjacent half-open interval [now - 100, now + 10) does not overlap [now - 500, now - 100)
    // and is active at observed_at_unix == now.
    clock.set(now);
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a2.clone(),
        display_name: "win-2".to_owned(),
        hostname: Some("win-2.hospital.example".to_owned()),
        aliases: vec![make_windowed_alias(now - 100, now + 10)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now,
    })?;

    // 2. Zero-match saved query and dynamic group still enforce wall-clock budget
    let tight_limits = QueryGovernorLimits {
        max_nodes_scanned: 100,
        max_results: 100,
        max_predicate_depth: 8,
        max_predicate_nodes: 32,
        max_wall_clock_ms: 10,
    };
    let never_match_query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-never-match".to_owned(),
        name: "never matching os".to_owned(),
        predicate: QueryPredicate::OsFamilyEquals("nonexistent-os".to_owned()),
        limits: tight_limits,
    };
    let expired_meter = || Duration::from_millis(50);
    assert!(matches!(
        store.run_saved_query_with_clock(&never_match_query, 3_600, expired_meter),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));
    let never_match_group = DynamicGroup {
        tenant_id: t.clone(),
        group_id: "g-never-match".to_owned(),
        name: "never matching group".to_owned(),
        predicate: QueryPredicate::OsFamilyEquals("nonexistent-os".to_owned()),
        limits: tight_limits,
        purpose: GroupPurpose::PassiveObservation,
    };
    assert!(matches!(
        store.evaluate_group_with_clock(&never_match_group, &BTreeSet::new(), 3_600, expired_meter),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            ..
        })
    ));

    // 3. Snapshot evidence record IDs always derive bounded content-addressed hashes
    let asset_a1 = store
        .get_asset_view(&t, &a1)?
        .ok_or("expected asset a1 to exist")?;
    let long_snap_id = "s".repeat(216);
    let snap = sample_snapshot(
        t.clone(),
        a1.clone(),
        &long_snap_id,
        "2023-11-14T22:13:20Z",
        now,
        "linux",
        Vec::new(),
    )?;
    let snap_digest = snap.snapshot_digest;
    let short_derived = derive_inventory_evidence_record_id(&t, &a1, "s", &snap_digest)?;
    assert!(short_derived.starts_with("h2:"));
    assert!(short_derived.len() <= 128);

    let derived_a = derive_inventory_evidence_record_id(&t, &a1, &long_snap_id, &snap_digest)?;
    let derived_b = derive_inventory_evidence_record_id(&t, &a1, &long_snap_id, &snap_digest)?;
    let derived_other_asset =
        derive_inventory_evidence_record_id(&t, &a2, &long_snap_id, &snap_digest)?;
    let derived_other_tenant =
        derive_inventory_evidence_record_id(&tenant_b()?, &a1, &long_snap_id, &snap_digest)?;
    let derived_other_digest = derive_inventory_evidence_record_id(
        &t,
        &a1,
        &long_snap_id,
        &Sha256Digest::from_bytes([0xee; 32]),
    )?;
    assert_eq!(derived_a, derived_b);
    assert_ne!(derived_a, derived_other_asset);
    assert_ne!(derived_a, derived_other_tenant);
    assert_ne!(derived_a, derived_other_digest);
    assert_ne!(derived_a, short_derived);
    assert!(derived_a.starts_with("h2:"));
    assert!(derived_a.len() <= 128);
    assert!(matches!(
        derive_inventory_evidence_record_id(
            &TenantId::parse("00000000-0000-0000-0000-000000000000")?,
            &a1,
            &long_snap_id,
            &snap_digest,
        ),
        Err(InventoryError::NilTenant)
    ));

    let auth_snap = auth_snapshot(snap)?;
    let sig = test_evidence_signature()?;
    let ev = build_inventory_evidence_record(&asset_a1, &auth_snap, AuthoritySource::Server, &sig)?;
    let JsonValue::Object(root) = ev else {
        return Err("expected evidence record object".into());
    };
    assert_eq!(root.get("record_id"), Some(&JsonValue::String(derived_a)));
    let ocsf = project_snapshot_to_ocsf(
        &asset_a1,
        &auth_snap,
        AuthoritySource::Server,
        &sig,
        &accepting_evidence_verifier(),
    )?;
    assert_eq!(ocsf.manifest.class_uid, Some(5001));
    Ok(())
}

#[test]
fn empty_compound_query_predicates_fail_closed() -> TestResult {
    let now = 1_700_008_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xD1)?;
    let actor = principal("operator@hospital.example")?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "pred-host".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-pred-host", now - 60, None)?],
        actor: auth_requester_principal(&t, actor)?,
        observed_at_unix: now,
    })?;
    let view_stored = store
        .get_asset_view(&t, &a1)?
        .ok_or("expected stored asset view")?;
    let empty_kinds = BTreeSet::new();
    let view = AssetQueryView::new(&view_stored, None, None, &empty_kinds)?;

    let limits = QueryGovernorLimits {
        max_nodes_scanned: 100,
        max_results: 100,
        max_predicate_depth: 8,
        max_predicate_nodes: 32,
        max_wall_clock_ms: 5_000,
    };
    let invalid_predicates = [
        (QueryPredicate::And(Vec::new()), "query_predicate.and"),
        (QueryPredicate::Or(Vec::new()), "query_predicate.or"),
        (
            QueryPredicate::Not(Box::new(QueryPredicate::And(Vec::new()))),
            "query_predicate.and",
        ),
        (
            QueryPredicate::And(vec![
                QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
                QueryPredicate::Or(Vec::new()),
            ]),
            "query_predicate.or",
        ),
    ];
    for (idx, (pred, expected_field)) in invalid_predicates.into_iter().enumerate() {
        assert!(matches!(
            pred.validate_bounds(&limits),
            Err(InventoryError::InvalidField { field, .. }) if field == expected_field
        ));
        let query = SavedQuery {
            tenant_id: t.clone(),
            query_id: format!("q-empty-{idx}"),
            name: "empty compound".to_owned(),
            predicate: pred.clone(),
            limits,
        };
        assert!(matches!(
            evaluate_saved_query(&query, &[view], now, 3_600),
            Err(InventoryError::InvalidField { field, .. }) if field == expected_field
        ));
        let group = DynamicGroup {
            tenant_id: t.clone(),
            group_id: format!("g-empty-{idx}"),
            name: "empty compound group".to_owned(),
            predicate: pred,
            limits,
            purpose: GroupPurpose::PassiveObservation,
        };
        assert!(matches!(
            evaluate_dynamic_group(&group, &[view], &BTreeSet::new(), now, 3_600),
            Err(InventoryError::InvalidField { field, .. }) if field == expected_field
        ));
    }
    Ok(())
}

#[test]
fn query_and_dynamic_group_wall_clock_governor_enforces_empty_final_and_diff_boundaries()
-> TestResult {
    use std::cell::Cell;

    let now = 1_700_009_000u64;
    let (_clock, mut store) = clocked_store(now);
    let t = tenant_a()?;
    let a1 = asset_id(0xE1)?;
    let a2 = asset_id(0xE2)?;
    let actor = principal("operator@hospital.example")?;
    store.correlate_or_register_asset(AssetObservationRequest {
        tenant_id: t.clone(),
        proposed_asset_id: a1.clone(),
        display_name: "clock-host-1".to_owned(),
        hostname: None,
        aliases: vec![auth_alias_for(&t, "ek-clock-1", now - 60, None)?],
        actor: auth_requester_principal(&t, actor.clone())?,
        observed_at_unix: now,
    })?;
    let view1_stored = store
        .get_asset_view(&t, &a1)?
        .ok_or("expected stored view 1")?;
    let empty_kinds = BTreeSet::new();
    let view1 = AssetQueryView::new(&view1_stored, None, None, &empty_kinds)?;

    let tight_limits = QueryGovernorLimits {
        max_nodes_scanned: 100,
        max_results: 100,
        max_predicate_depth: 6,
        max_predicate_nodes: 32,
        max_wall_clock_ms: 10,
    };
    let query = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-clock-bounds".to_owned(),
        name: "clock bounds".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: tight_limits,
    };
    let group = DynamicGroup {
        tenant_id: t.clone(),
        group_id: "g-clock-bounds".to_owned(),
        name: "clock bounds group".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: tight_limits,
        purpose: GroupPurpose::PassiveObservation,
    };

    // 1. Empty view slice still enforces wall-clock deadline (and allows exact boundary == limit).
    let empty_views: [AssetQueryView<'_>; 0] = [];
    assert!(
        evaluate_saved_query_with_clock(&query, &empty_views, now, 3_600, || {
            Duration::from_millis(10)
        })
        .is_ok()
    );
    assert!(matches!(
        evaluate_saved_query_with_clock(&query, &empty_views, now, 3_600, || {
            Duration::from_millis(11)
        }),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 11,
        })
    ));
    assert!(
        evaluate_dynamic_group_with_clock(
            &group,
            &empty_views,
            &BTreeSet::new(),
            now,
            3_600,
            || Duration::from_millis(10),
        )
        .is_ok()
    );
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &group,
            &empty_views,
            &BTreeSet::new(),
            now,
            3_600,
            || Duration::from_millis(11),
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 11,
        })
    ));

    // 2. Single-view query crossing deadline on the final post-loop poll fails closed.
    let calls = Cell::new(0u64);
    let final_poll_exceeded = || {
        let c = calls.get();
        calls.set(c + 1);
        if c == 0 {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(12)
        }
    };
    assert!(matches!(
        evaluate_saved_query_with_clock(&query, &[view1], now, 3_600, final_poll_exceeded),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 12,
        })
    ));

    // 3. Dynamic group crossing deadline during `added` diff construction fails closed.
    let added_calls = Cell::new(0u64);
    let added_exceeded = || {
        let c = added_calls.get();
        added_calls.set(c + 1);
        // Poll 0 covers the single-view scan; poll 1 fires inside the `added` loop.
        if c < 1 {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(13)
        }
    };
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &group,
            &[view1],
            &BTreeSet::new(),
            now,
            3_600,
            added_exceeded,
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 13,
        })
    ));
    assert_eq!(added_calls.get(), 2);

    // 4. Dynamic group crossing deadline during `removed` diff construction fails closed.
    let removed_calls = Cell::new(0u64);
    let removed_exceeded = || {
        let c = removed_calls.get();
        removed_calls.set(c + 1);
        // Poll 0 covers scan, poll 1 covers `added` (a1), poll 2 fires in `removed` (a2).
        if c < 2 {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(14)
        }
    };
    let prev_with_removed = BTreeSet::from([a2]);
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &group,
            &[view1],
            &prev_with_removed,
            now,
            3_600,
            removed_exceeded,
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 14,
        })
    ));
    assert_eq!(removed_calls.get(), 3);

    // 5. Dynamic group crossing deadline on the final post-diff poll fails closed.
    let final_diff_calls = Cell::new(0u64);
    let final_diff_exceeded = || {
        let c = final_diff_calls.get();
        final_diff_calls.set(c + 1);
        // Polls 0..=2 cover scan, `added`, and `removed`; poll 3 is the final post-diff check.
        if c < 3 {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(15)
        }
    };
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &group,
            &[view1],
            &prev_with_removed,
            now,
            3_600,
            final_diff_exceeded,
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 15,
        })
    ));
    assert_eq!(final_diff_calls.get(), 4);

    // 6. Exact MAX_QUERY_RESULTS_CEILING previous_members succeeds; +1 fails closed.
    let mut oversized_prev = BTreeSet::new();
    for idx in 0..=MAX_QUERY_RESULTS_CEILING {
        let id = AssetId::parse(&format!("{:08x}-1111-4111-8111-{:012x}", idx + 1, idx + 1))?;
        oversized_prev.insert(id);
    }
    assert!(matches!(
        evaluate_dynamic_group_with_clock(
            &group,
            &empty_views,
            &oversized_prev,
            now,
            3_600,
            || Duration::from_millis(1),
        ),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "previous_members",
            limit,
            observed,
        }) if limit == MAX_QUERY_RESULTS_CEILING && observed == MAX_QUERY_RESULTS_CEILING + 1
    ));
    let _ = oversized_prev.pop_last();
    assert_eq!(oversized_prev.len(), MAX_QUERY_RESULTS_CEILING);
    let exact_boundary_diff = evaluate_dynamic_group_with_clock(
        &group,
        &empty_views,
        &oversized_prev,
        now,
        3_600,
        || Duration::from_millis(1),
    )?;
    assert_eq!(exact_boundary_diff.removed.len(), MAX_QUERY_RESULTS_CEILING);

    // 7. Repository store empty-tenant query/group also enforce wall-clock deadline.
    let empty_tenant = tenant_b()?;
    let empty_q = SavedQuery {
        tenant_id: empty_tenant.clone(),
        query_id: "q-empty-tenant-clock".to_owned(),
        name: "empty tenant clock".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: tight_limits,
    };
    assert!(matches!(
        store.run_saved_query_with_clock(&empty_q, 3_600, || Duration::from_millis(11)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 11,
        })
    ));
    let empty_g = DynamicGroup {
        tenant_id: empty_tenant,
        group_id: "g-empty-tenant-clock".to_owned(),
        name: "empty tenant group clock".to_owned(),
        predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        limits: tight_limits,
        purpose: GroupPurpose::PassiveObservation,
    };
    assert!(matches!(
        store.evaluate_group_with_clock(&empty_g, &BTreeSet::new(), 3_600, || {
            Duration::from_millis(11)
        }),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "wall_clock_ms",
            limit: 10,
            observed: 11,
        })
    ));
    Ok(())
}

#[test]
fn opengraph_import_rejects_oversized_payload_before_json_parsing() -> TestResult {
    assert_eq!(MAX_OPENGRAPH_JSON_BYTES, 4_194_304);
    let t = tenant_a()?;
    let at_limit = " ".repeat(MAX_OPENGRAPH_JSON_BYTES);
    assert!(matches!(
        import_opengraph_json(&t, &at_limit),
        Err(InventoryError::GraphFormat(_))
    ));
    let oversized = " ".repeat(MAX_OPENGRAPH_JSON_BYTES + 1);
    assert!(matches!(
        import_opengraph_json(&t, &oversized),
        Err(InventoryError::LimitExceeded {
            limit: "opengraph.raw_json_bytes",
            max,
            found,
        }) if max == MAX_OPENGRAPH_JSON_BYTES && found == MAX_OPENGRAPH_JSON_BYTES + 1
    ));
    Ok(())
}

#[test]
fn predicate_validation_enforces_node_budget_before_enqueueing_wide_children() -> TestResult {
    let t = tenant_a()?;
    let leaf = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);

    // Zero depth or zero node budget fails closed before traversing any node.
    let zero_depth = SavedQuery {
        tenant_id: t.clone(),
        query_id: "q-zero-depth".to_owned(),
        name: "zero depth".to_owned(),
        predicate: leaf.clone(),
        limits: QueryGovernorLimits {
            max_predicate_depth: 0,
            ..default_limits()
        },
    };
    assert!(matches!(
        zero_depth.validate(),
        Err(InventoryError::InvalidField {
            field: "query_limits.max_predicate_depth",
            ..
        })
    ));
    let limits_with =
        |max_predicate_depth: usize, max_predicate_nodes: usize| QueryGovernorLimits {
            max_predicate_depth,
            max_predicate_nodes,
            ..default_limits()
        };
    assert!(matches!(
        leaf.validate_bounds(&limits_with(0, 4)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            limit: 0,
            observed: 1,
        })
    ));
    assert!(matches!(
        leaf.validate_bounds(&limits_with(4, 0)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 0,
            observed: 1,
        })
    ));

    // Exact node budget succeeds for And/Or/Not, and +1 child fails before enqueueing children.
    let max_nodes = 4usize;
    let exact_and = QueryPredicate::And(vec![leaf.clone(); max_nodes - 1]);
    exact_and.validate_bounds(&limits_with(4, max_nodes))?;
    let wide_and = QueryPredicate::And(vec![leaf.clone(); max_nodes]);
    assert!(matches!(
        wide_and.validate_bounds(&limits_with(4, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 4,
            observed: 5,
        })
    ));

    let exact_or = QueryPredicate::Or(vec![leaf.clone(); max_nodes - 1]);
    exact_or.validate_bounds(&limits_with(4, max_nodes))?;
    let wide_or = QueryPredicate::Or(vec![leaf.clone(); max_nodes]);
    assert!(matches!(
        wide_or.validate_bounds(&limits_with(4, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 4,
            observed: 5,
        })
    ));

    // Very wide composite predicate (1024 children) fails immediately on the root node.
    let huge_and = QueryPredicate::And(vec![leaf.clone(); 1_024]);
    assert!(matches!(
        huge_and.validate_bounds(&limits_with(4, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 4,
            observed: 1_025,
        })
    ));
    let huge_or = QueryPredicate::Or(vec![leaf.clone(); 1_024]);
    assert!(matches!(
        huge_or.validate_bounds(&limits_with(4, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 4,
            observed: 1_025,
        })
    ));

    // Exact depth boundary succeeds for And/Or/Not, and exceeding depth by 1 fails fail-closed.
    exact_and.validate_bounds(&limits_with(2, max_nodes))?;
    assert!(matches!(
        exact_and.validate_bounds(&limits_with(1, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            limit: 1,
            observed: 2,
        })
    ));
    exact_or.validate_bounds(&limits_with(2, max_nodes))?;
    assert!(matches!(
        exact_or.validate_bounds(&limits_with(1, max_nodes)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            limit: 1,
            observed: 2,
        })
    ));

    // Not counts its child against both depth and remaining node budgets before enqueueing.
    let not_leaf = QueryPredicate::Not(Box::new(leaf));
    not_leaf.validate_bounds(&limits_with(2, 2))?;
    assert!(matches!(
        not_leaf.validate_bounds(&limits_with(1, 2)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_depth",
            limit: 1,
            observed: 2,
        })
    ));
    assert!(matches!(
        not_leaf.validate_bounds(&limits_with(4, 1)),
        Err(InventoryError::QueryGovernorExceeded {
            metric: "predicate_nodes",
            limit: 1,
            observed: 2,
        })
    ));
    Ok(())
}
